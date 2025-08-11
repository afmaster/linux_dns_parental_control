# linux_dns_parental_control

Aplica controle por DNS (FamilyShield) apenas para o usuário indicado:
- Redireciona DNS IPv4 (porta 53) -> 208.67.222.123
- Bloqueia DNS IPv6 (porta 53)
- Bloqueia DNS-over-TLS (porta 853) IPv4/IPv6
- Persiste via systemd (um serviço por usuário)

Uso:
```
sudo ./install_parental_dns.sh --user <usuario> [--remove]
```

Exemplo:
```
chmod +x install_parental_dns.sh
sudo ./install_parental_dns.sh --user livia

```

Remover controle parental:
```
sudo ./install_parental_dns.sh --user livia --remove
```
