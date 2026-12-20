# 🤖 DIO Agent — Mentor de Cibersegurança (`vulnerability-analysis`)

---

## 1. Especialização do Agente e Motivação

Este fork adapta o **[DIO Agent](https://github.com/digitalinnovationone/dio-agent)** para atuar como um **mentor de AppSec e análise de vulnerabilidades**. Em vez de devolver comandos ou correções prontas de imediato, a especialização orienta o agente a:

1. **Coletar contexto primeiro** (ambiente, exposição, autenticação, dados sensíveis e controles existentes);
2. **Explicar a falha e o risco em alto nível**, relacionando com o **MITRE ATT&CK** quando aplicável;
3. **Padronizar a severidade** avaliando **Impacto**, **Probabilidade** e **Severidade**;
4. **Conduzir correção e validação** em ambiente controlado.

Como o agente aprende por arquivos em Markdown (sem retreinar o modelo), a especialização foi construída combinando *skill*, base de conhecimento, ajuste de *persona* e roteamento no `AGENTS.md`.

---

## 2. Arquivos Criados e Alterados

| Caminho | Tipo | Finalidade |
| :--- | :--- | :--- |
| `skills/vulnerability-analysis/SKILL.md` | Criado | Roteiro operacional da *skill* (com `name` e `description`, triagem, severidade e defesa) |
| `skills/vulnerability-analysis/README.md` | Criado | Explicação da *skill* para leitura humana e referência cruzada |
| `agent/knowledge/security-basics.md` | Criado | Base conceitual (vulnerabilidade, ameaça, risco, tríade CID e boas práticas) |
| `agent/persona.md` | Alterado | Trecho de postura de mentor de AppSec (perguntar antes de sugerir comandos) |
| `AGENTS.md` | Alterado | Linha na tabela de *skills* indicando quando acionar `vulnerability-analysis` |
| `examples/app_vulnerable.py` | Criado | Exemplo didático de autenticação vulnerável a SQL Injection (concatenação) |
| `examples/app_fixed.py` | Criado | Exemplo corrigido com consulta parametrizada e *hash* com *salt* (`PBKDF2-HMAC-SHA256`) |

---

## 3. Exemplos de Código (Antes e Depois)

### 3.1. Versão Vulnerável — `examples/app_vulnerable.py`
Concatena diretamente as entradas `username` e `password` na string SQL, permitindo alteração da lógica da consulta (*SQL Injection*).

```python
import sqlite3


def authenticate(db_path: str, username: str, password: str) -> bool:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Falha intencional: concatenação direta permite injeção de SQL.
    query = (
        "SELECT id FROM users WHERE username = '"
        + username
        + "' AND password = '"
        + password
        + "'"
    )
    cursor.execute(query)
    row = cursor.fetchone()
    conn.close()
    return row is not None

### 3.2. Versão Corrigida — `examples/app_fixed.py`
Utiliza consulta parametrizada, separando código SQL de dados, e armazena/verifica senhas com hash e salt.

import hashlib
import sqlite3


def _hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()


def authenticate(db_path: str, username: str, password: str) -> bool:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Mitigação: consulta parametrizada separa código SQL de dados.
    cursor.execute(
        "SELECT id, password_hash, salt FROM users WHERE username = ?",
        (username,),
    )
    row = cursor.fetchone()
    conn.close()

    if not row:
        return False

    _, stored_hash, salt = row
    return _hash_password(password, salt) == stored_hash

---

## 4. Documentação da Execução

### Cenário A — Análise de `examples/app_vulnerable.py`
* **Prompt do usuário:** *"Analise `examples/app_vulnerable.py` como especialista em AppSec."*
* **Resposta esperada do agente:**
  1. **Triagem de contexto:** Pergunta se o código está em laboratório ou produção, se há exposição externa e se existem controles como WAF ou *rate limit*.
  2. **Diagnóstico:** Aponta **SQL Injection** por concatenação de strings (`username` e `password`), associado em alto nível à técnica *Exploit Public-Facing Application* (`T1190`) do MITRE ATT&CK quando exposto em aplicação web.
  3. **Classificação padronizada:**
     - **Impacto:** Alto — pode permitir bypass de autenticação e leitura indevida de dados.
     - **Probabilidade:** Alta — a falha está diretamente no fluxo de login sem sanitização ou parametrização.
     - **Severidade:** Crítica — combinação de alto impacto com fácil exploração.
  4. **Correção e validação:** Recomenda consulta parametrizada + *hash* de senha com *salt* (conforme `examples/app_fixed.py`) e nova varredura após a alteração.

### Cenário B — Reanálise de `examples/app_fixed.py`
* **Resultado esperado:** Confirma que o uso de *placeholders* (`?`) separa dados de instruções SQL, mitigando o vetor de SQL Injection no ponto analisado, e sugere boas práticas complementares (uso de `hmac.compare_digest` para comparação em tempo constante e limitação de tentativas de login).

---

## 5. Melhoria Escolhida

A melhoria aplicada foi a **padronização da saída de risco e o foco em revisão defensiva** (`Impacto`, `Probabilidade` e `Severidade` com justificativa curta + revisão de código antes da produção), facilitando comparar cenários de aplicação e infraestrutura de forma consistente.