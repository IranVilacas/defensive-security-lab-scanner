# Defensive Security Lab Scanner

Auditoria defensiva de hardening para **localhost e laboratório próprio** — headers HTTP, configuração da aplicação, detecção em logs e checklist OWASP Top 10. Feito em Python (somente biblioteca padrão), com testes e CI.

> 🇬🇧 English version: [README.en.md](README.en.md)

## Escopo e limites (por design)

Este projeto é **defensivo**. Ele existe para você endurecer o seu próprio serviço de laboratório e aprender a ler sinais de ataque nos seus logs.

**O que ele faz**

- Faz **uma única requisição GET comum** a um alvo `localhost`/`127.0.0.1`/`::1` (ou IP privado de lab, só com confirmação explícita de que o lab é seu) e analisa os headers de resposta.
- Analisa um arquivo JSON de configuração local (debug ligado, segredo fraco, CORS aberto, TLS sem verificação etc.) sem exibir valores de segredos.
- Analisa o **seu** log de acesso (formato combined do Apache/Nginx) e detecta padrões: rajadas de falha de login, rajadas de 404, user-agents de scanners conhecidos e pedidos a caminhos sensíveis.
- Gera um checklist OWASP Top 10 (2021) dizendo, para cada categoria, o que é automático aqui e o que continua sendo revisão manual.

**O que ele NÃO faz — e recusa fazer**

- ❌ Não escaneia terceiros: alvos públicos são recusados no código (`target.py`), incluindo endereço de metadata de nuvem (`169.254.169.254`) e hostnames de lab que resolvem para IP público.
- ❌ Sem payloads, sem fuzzing, sem enumeração de rotas/diretórios.
- ❌ Sem brute force e sem tentativas de login (ele só *detecta* esse padrão no seu log).
- ❌ Sem exploração, sem bypass, sem seguir redirecionamento para outro host.

Se você precisa testar um sistema que não é seu, o caminho é autorização formal do dono e ferramentas profissionais de pentest — não este projeto.

## Uso

Requer Python 3.11+. Sem dependências externas.

```bash
git clone https://github.com/IranVilacas/defensive-security-lab-scanner.git
cd defensive-security-lab-scanner
export PYTHONPATH=src          # ou: pip install -e .

# 1) Auditar um serviço seu rodando localmente (ex.: python -m http.server 8000)
python -m lab_scanner scan http://127.0.0.1:8000/

# Lab em IP privado (só se for seu — as duas flags são obrigatórias)
python -m lab_scanner scan http://192.168.1.10:8000/ --allow-private-lab --confirm-own-lab

# 2) Analisar headers salvos, configuração e logs (arquivos de exemplo inclusos)
python -m lab_scanner headers examples/headers.example.json --https
python -m lab_scanner config  examples/lab-config.example.json
python -m lab_scanner logs    examples/sample-access.log

# 3) Checklist OWASP
python -m lab_scanner checklist

# Saída em JSON / inglês / falhar no CI se houver achado alto
python -m lab_scanner --lang en --format json logs examples/sample-access.log
python -m lab_scanner --fail-on high config examples/lab-config.example.json
```

Tentativa contra alvo público (recusada, exit code 2):

```bash
$ python -m lab_scanner scan https://example.com/
error: target refused: only localhost / *.localhost (or a confirmed *.local/*.lab lab) hostnames are allowed
```

## O que é verificado

| Área | Verificações |
|---|---|
| Headers | CSP (ausente / `unsafe-inline`/`unsafe-eval`), HSTS em HTTPS, `X-Content-Type-Options`, proteção anti-clickjacking, Referrer-Policy, Permissions-Policy, vazamento de versão (`Server`/`X-Powered-By`), CORS `*` (com credenciais = alto), cookies sem `HttpOnly`/`Secure`/`SameSite` |
| Config (JSON) | `debug` ligado, segredo fraco/curto, CORS/`allowed_hosts` com `*`, verificação TLS desligada, cookie de sessão sem `Secure`, senha mínima < 12 |
| Logs | ≥10 falhas 401/403 do mesmo IP, ≥20 respostas 404 do mesmo IP, user-agent de scanner conhecido, pedidos a `/.env`, `/.git`, traversal etc., rajada de erros 5xx |
| Checklist | OWASP Top 10 (2021) A01–A10 com cobertura automática × revisão manual |

Cada achado traz severidade, referência OWASP, evidência mínima e correção sugerida em PT/EN, além de uma pontuação de postura 0–100.

> ⚠️ **Honestidade da ferramenta:** "nenhum achado" significa apenas que as verificações automáticas acima passaram. Não prova ausência de vulnerabilidades (injeção, controle de acesso e lógica de negócio exigem revisão de código/testes no seu lab).

## Arquitetura

```
src/lab_scanner/
  target.py       # allow-list: loopback por padrão; lab privado só confirmado
  scanner.py      # um único GET ao alvo permitido; não segue redirects
  headers.py      # análise pura de headers/cookies/CORS
  config_check.py # revisão de config JSON local (sem vazar segredos)
  log_analysis.py # detecção em logs próprios (combined format)
  checklist.py    # OWASP Top 10: automático × manual
  findings.py     # modelo de achado + pontuação
  report.py       # relatório Markdown PT/EN
  cli.py          # comandos scan/headers/config/logs/checklist
tests/            # unittest (stdlib) — inclui servidor local em 127.0.0.1
examples/         # headers/config/log sintéticos para experimentar
docs/             # notas de uso em laboratório
.github/workflows/ci.yml  # testes em Python 3.11/3.12 + smoke anti-alvo-público
```

Decisões que valem destacar:

- **A trava de alvo é a feature principal**, não um aviso no README: ela roda antes de qualquer socket e tem testes dedicados (público, metadata, credenciais na URL, DNS de lab apontando para fora).
- **Zero dependências**: roda em qualquer máquina com Python 3.11+, e o CI não precisa instalar nada.
- **Funções puras de análise** (`headers`, `config`, `logs`) separadas do único ponto que faz rede (`scanner.py`) — fácil de testar e auditar.

## Testes

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Os testes sobem um servidor HTTP efêmero em `127.0.0.1`, confirmam que o scan faz **exatamente uma** requisição e que alvo público é bloqueado antes de qualquer conexão.

## Roteiro de estudo / próximos passos

- [ ] Suporte a config YAML/TOML além de JSON
- [ ] Janela de tempo na detecção de logs (rajada em X minutos, não só total)
- [ ] Relatório HTML simples a partir do JSON
- [ ] Comparar dois relatórios (antes/depois do hardening)

## Licença

MIT — veja [LICENSE](LICENSE). Use somente em sistemas seus ou com autorização formal.

---
<!-- marca-iran-vilacas -->
### ✦ Marca do autor

<p align="center"><img src="https://raw.githubusercontent.com/IranVilacas/IranVilacas/main/assets/marca-iran.jpg" alt="Marca de Iran Vilacas" width="420"></p>

**Iran Vilacas** — Analista de Desenvolvimento Jr. | Sistemas de Informação  
[GitHub](https://github.com/IranVilacas) · [LinkedIn](https://www.linkedin.com/in/iran-vilacas-0ba99320a/) · Rio das Ostras/RJ, Brasil

> Construído com curiosidade, código e persistência. — **Iran Vilacas**
