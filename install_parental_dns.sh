#!/usr/bin/env bash
# install_parental_dns.sh
# Aplica controle por DNS (FamilyShield) apenas para o usuário indicado.
# - Redireciona DNS IPv4 (porta 53) -> 208.67.222.123
# - Bloqueia DNS IPv6 (porta 53)
# - Bloqueia DNS-over-TLS (porta 853) IPv4/IPv6
# - Persiste via systemd (um serviço por usuário)
# Uso:
#   sudo ./install_parental_dns.sh --user <usuario> [--remove]
# Exemplo:
#   sudo ./install_parental_dns.sh --user livia
#   sudo ./install_parental_dns.sh --user livia --remove

set -euo pipefail

FAMILYSHIELD_A="208.67.222.123"
FAMILYSHIELD_B="208.67.220.123"
APPLY_SCRIPT="/usr/local/sbin/parental-dns-apply.sh"

usage() {
  cat <<USAGE
Uso: sudo $0 --user <usuario> [--remove]
  --user, -u    Nome do usuário alvo (obrigatório)
  --remove      Remove as regras e desabilita o serviço para esse usuário
  --help, -h    Mostra esta ajuda
Exemplos:
  sudo $0 --user livia
  sudo $0 --user livia --remove
USAGE
}

require_root() {
  if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    echo "Este script precisa de sudo/root." >&2
    exit 1
  fi
}

pkg_installed() { dpkg -s "$1" >/dev/null 2>&1; }

install_deps() {
  if ! pkg_installed nftables; then
    apt-get update -y
    apt-get install -y nftables
  fi
  systemctl enable --now nftables
}

ensure_user_exists() {
  local u="$1"
  if ! id -u "$u" >/dev/null 2>&1; then
    echo "Usuário '$u' não existe. Crie a conta primeiro." >&2
    exit 1
  fi
}

write_apply_script() {
  # Script genérico reutilizável: aplica/remove regras para o usuário passado em --user
  cat > "$APPLY_SCRIPT" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

FAMILYSHIELD_A="208.67.222.123"
FAMILYSHIELD_B="208.67.220.123"

USERNAME=""
CMD="--apply"

usage() {
  echo "Uso: sudo $(basename "$0") --user <usuario> [--apply|--remove]" >&2
}

# Parse args
while [[ $# -gt 0 ]]; do
  case "$1" in
    --user|-u) USERNAME="${2:-}"; shift 2 ;;
    --apply)   CMD="--apply"; shift ;;
    --remove|--uninstall) CMD="--remove"; shift ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Opção desconhecida: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "${USERNAME}" ]]; then
  echo "Falta --user <usuario>." >&2
  usage
  exit 2
fi

uid_for_user() { id -u "$USERNAME"; }

ensure_table() {
  local family="$1" table="$2"
  nft list table "$family" "$table" >/dev/null 2>&1 || nft add table "$family" "$table"
}

ensure_chain() {
  local family="$1" table="$2" chain="$3" type="$4" hook="$5" prio="$6"
  if ! nft list chain "$family" "$table" "$chain" >/dev/null 2>&1; then
    nft add chain "$family" "$table" "$chain" "{ type $type hook $hook priority $prio; }"
  fi
}

rule_exists() {
  local family="$1" table="$2" chain="$3" pattern="$4"
  nft -a list chain "$family" "$table" "$chain" 2>/dev/null | grep -Fq "$pattern"
}

add_rule_if_missing() {
  local family="$1" table="$2" chain="$3" pattern="$4" rule_cmd="$5"
  if ! rule_exists "$family" "$table" "$chain" "$pattern"; then
    nft add rule "$family" "$table" "$chain" $rule_cmd
  fi
}

apply_rules() {
  local UID
  UID="$(uid_for_user)"

  # NAT IPv4: forçar DNS 53 -> FamilyShield_A (evita loop se destino já for FamilyShield)
  ensure_table ip nat
  ensure_chain ip nat output nat output -100
  add_rule_if_missing ip nat output \
    "ip daddr != { $FAMILYSHIELD_A, $FAMILYSHIELD_B } meta skuid $UID udp dport 53 dnat to $FAMILYSHIELD_A" \
    "ip daddr != { $FAMILYSHIELD_A, $FAMILYSHIELD_B } meta skuid $UID udp dport 53 dnat to $FAMILYSHIELD_A"
  add_rule_if_missing ip nat output \
    "ip daddr != { $FAMILYSHIELD_A, $FAMILYSHIELD_B } meta skuid $UID tcp dport 53 dnat to $FAMILYSHIELD_A" \
    "ip daddr != { $FAMILYSHIELD_A, $FAMILYSHIELD_B } meta skuid $UID tcp dport 53 dnat to $FAMILYSHIELD_A"

  # IPv6: bloquear DNS 53 só para o usuário
  ensure_table ip6 filter
  ensure_chain ip6 filter output filter output 0
  add_rule_if_missing ip6 filter output \
    "meta skuid $UID udp dport 53 drop" \
    "meta skuid $UID udp dport 53 drop"
  add_rule_if_missing ip6 filter output \
    "meta skuid $UID tcp dport 53 drop" \
    "meta skuid $UID tcp dport 53 drop"

  # Bloquear DNS-over-TLS (853) para o usuário em IPv4+IPv6
  ensure_table inet filter
  ensure_chain inet filter output filter output 0
  add_rule_if_missing inet filter output \
    "meta skuid $UID tcp dport 853 drop" \
    "meta skuid $UID tcp dport 853 drop"
  add_rule_if_missing inet filter output \
    "meta skuid $UID udp dport 853 drop" \
    "meta skuid $UID udp dport 853 drop"
}

remove_rules() {
  local UID
  UID="$(uid_for_user)"

  nft -a list chain ip nat output 2>/dev/null | \
    awk -v u="$UID" -v a="$FAMILYSHIELD_A" -v b="$FAMILYSHIELD_B" '
      /handle/ && /meta skuid/ && $0 ~ ("meta skuid " u) && /dport 53/ && /dnat to/ {
        print "nft delete rule ip nat output handle " $NF
      }' | bash || true

  nft -a list chain ip6 filter output 2>/dev/null | \
    awk -v u="$UID" '/handle/ && /meta skuid/ && $0 ~ ("meta skuid " u) && /dport 53/ {
      print "nft delete rule ip6 filter output handle " $NF
    }' | bash || true

  nft -a list chain inet filter output 2>/dev/null | \
    awk -v u="$UID" '/handle/ && /meta skuid/ && $0 ~ ("meta skuid " u) && /dport 853/ {
      print "nft delete rule inet filter output handle " $NF
    }' | bash || true
}

case "$CMD" in
  --apply)  apply_rules ;;
  --remove) remove_rules ;;
  *) usage; exit 2 ;;
esac
EOF
  chmod +x "$APPLY_SCRIPT"
}

write_service_unit() {
  local user="$1"
  local unit="/etc/systemd/system/parental-dns-${user}.service"
  cat > "$unit" <<EOF
[Unit]
Description=Aplicar regras nftables de DNS FamilyShield para ${user}
After=network.target nftables.service
Wants=nftables.service

[Service]
Type=oneshot
ExecStart=${APPLY_SCRIPT} --apply --user ${user}

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now "parental-dns-${user}.service"
}

disable_service_unit() {
  local user="$1"
  local unit="parental-dns-${user}.service"
  if systemctl list-unit-files | grep -q "^${unit}"; then
    systemctl disable --now "$unit" || true
    rm -f "/etc/systemd/system/${unit}"
    systemctl daemon-reload
  fi
}

# -------- main --------
USER_ARG=""
ACTION="apply"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user|-u) USER_ARG="${2:-}"; shift 2 ;;
    --remove|--uninstall) ACTION="remove"; shift ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Opção desconhecida: $1" >&2; usage; exit 2 ;;
  end;
done 2>/dev/null || true

# (fallback para bash sem 'end;' caso shell não aceite;)  # no-op

# Re-parse simples sem 'end;' para máxima compatibilidade:
if [[ -z "${USER_ARG:-}" ]]; then
  # tenta parse de novo (caso a linha com 'end;' tenha quebrado)
  USER_ARG=""
  ACTION="apply"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --user|-u) USER_ARG="${2:-}"; shift 2 ;;
      --remove|--uninstall) ACTION="remove"; shift ;;
      --help|-h) usage; exit 0 ;;
      *) echo "Opção desconhecida: $1" >&2; usage; exit 2 ;;
    esac
  done
fi

if [[ -z "$USER_ARG" ]]; then
  usage
  exit 2
fi

require_root
ensure_user_exists "$USER_ARG"
install_deps
write_apply_script

if [[ "$ACTION" == "remove" ]]; then
  # desabilita serviço e remove regras
  disable_service_unit "$USER_ARG"
  "$APPLY_SCRIPT" --remove --user "$USER_ARG"
  echo "✅ Regras removidas e serviço desabilitado pa

