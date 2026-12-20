# Fundamentos de Segurança da Informação

## Conceitos Essenciais

- **Vulnerabilidade:** Fraqueza em código, configuração, arquitetura ou processo que pode ser explorada.
- **Ameaça:** Agente, evento ou ação capaz de explorar uma vulnerabilidade (ex.: automação de ataques, *phishing*, erro operacional).
- **Risco:** Combinação entre a **probabilidade** de uma ameaça explorar uma vulnerabilidade e o **impacto** causado ao ativo ou negócio.

## Tríade CID

- **Confidencialidade:** Garantir que informações sejam acessadas apenas por pessoas ou sistemas autorizados.
- **Integridade:** Assegurar que dados e configurações permaneçam exatos e não sejam alterados de forma indevida.
- **Disponibilidade:** Manter sistemas e dados acessíveis e operacionais quando necessários.

## Boas Práticas Defensivas

- **Validação e parametrização de entradas:** Separar código de dados (ex.: consultas SQL parametrizadas) para evitar injeções.
- **Princípio do menor privilégio:** Conceder apenas as permissões estritamente necessárias para cada usuário ou serviço.
- **Defesa em profundidade:** Combinar múltiplas camadas de proteção (código seguro, autenticação forte/MFA, segmentação de rede e monitoramento).
- **Revisão contínua (DevSecOps):** Avaliar riscos e correções antes da ida para produção.