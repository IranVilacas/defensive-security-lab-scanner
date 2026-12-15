# Guia de entrevista — Defensive Security Lab Scanner

Como apresentar este projeto (2 minutos):

> "É uma ferramenta defensiva em Python, sem dependências, que audita o hardening de um serviço meu em localhost: headers de segurança, configuração, detecção de padrões de ataque nos meus logs e um checklist OWASP Top 10. A decisão principal foi a trava de alvo: ela recusa qualquer endereço público no código, antes de abrir socket, e tem testes provando isso — inclusive o endereço de metadata de nuvem. O scan faz exatamente uma requisição GET comum; não tem payload, fuzzing nem brute force."

Perguntas prováveis e respostas curtas:

- **Por que limitar a localhost?** Porque o objetivo é hardening do meu próprio lab e aprendizado blue-team. Escanear terceiros sem autorização é ilegal/antiético; a trava transforma a intenção em garantia técnica testável.
- **Como você evita SSRF aqui?** Allow-list de loopback, lab privado só com confirmação explícita, hostname de lab precisa resolver só para IP privado/loopback, credenciais na URL são recusadas e redirect não é seguido. É o mesmo padrão que eu aplicaria num app que busca URLs do usuário (OWASP A10).
- **O que a ferramenta NÃO detecta?** Injeção, controle de acesso quebrado e lógica de negócio — por isso o checklist separa automático × manual e o relatório avisa que "sem achados" não prova segurança.
- **Por que zero dependências?** Portabilidade e superfície de ataque menor (OWASP A06); `http.client`, `ipaddress` e `unittest` da stdlib bastam.
- **Como testa código de rede sem rede?** Servidor HTTP efêmero em `127.0.0.1` nos testes, contando requisições para provar que é uma só; funções de análise são puras e testadas isoladas.
- **Próximo passo?** Janela de tempo na detecção de logs e suporte a YAML/TOML.
