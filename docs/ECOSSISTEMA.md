# NetWatch DNS no ecossistema

O **NetWatch DNS** é um monitor independente, orientado à observação e auditoria das consultas DNS de dispositivos que utilizam o servidor.

O produto complementar **DNS Control Pro / Ultimate** está em https://github.com/YuriPHB/dns-control-pro e acrescenta políticas de bloqueio e recursos de administração de rede.

## Política de evolução

- Manter este repositório funcional e independente.
- Compartilhar funcionalidades por migrações testadas, sem sobrescrever bancos SQLite ou configurações existentes.
- Evitar instalar NetWatch e DNS Control na mesma porta 53 ao mesmo tempo.
- Reservar a marca **DNS Control Ultimate** para o produto integrado; conservar **NetWatch DNS** para o monitor independente.

Os dois projetos são ferramentas de DNS, e não capturam automaticamente URLs, conteúdos de páginas ou tráfego HTTPS.
