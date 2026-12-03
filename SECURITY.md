# Política de segurança

## Escopo e implantação

Este software recebe consultas DNS de dispositivos de rede e pode registrar endereços IP e domínios. Os dados coletados devem ser tratados como informação sensível.

- Instale e opere apenas em redes próprias ou sob autorização expressa.
- Não exponha o painel administrativo HTTP diretamente à Internet.
- Prefira acesso administrativo por VPN ou HTTPS confiável, com autenticação.
- Não publique bancos SQLite, backups, tokens, senhas, chaves privadas nem logs com dados pessoais.
- Atualize o sistema operacional e a versão do Python usados no servidor.
- Garanta que as portas DNS sejam acessíveis apenas à rede de clientes autorizados.

## Como relatar uma vulnerabilidade

Não publique credenciais, endereços internos ou detalhes exploráveis em *issues* públicas.
Entre em contato com o mantenedor pela seção de contato do perfil GitHub, descrevendo o problema e uma forma segura de reproduzi-lo.

## Limitações

Este projeto não substitui firewall, antivírus, VPN ou uma solução profissional de gestão de endpoints. O acesso aos domínios só é visível quando o dispositivo efetivamente usa este DNS; DNS criptografado externo pode evitar o registro.

## Manutenção

Alterações de segurança devem incluir testes e passar por revisão em *pull request* antes de entrar na ramificação principal.
