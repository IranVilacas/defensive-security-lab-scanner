# Usando no seu laboratório

Roteiro curto e seguro para praticar hardening com este projeto, só na sua máquina/rede.

## 1. Suba um alvo seu

```bash
mkdir -p /tmp/lab && echo '<h1>lab</h1>' > /tmp/lab/index.html
python3 -m http.server 8000 --directory /tmp/lab --bind 127.0.0.1
```

## 2. Audite e leia os achados

```bash
PYTHONPATH=src python -m lab_scanner scan http://127.0.0.1:8000/
```

O `http.server` não envia CSP, `nosniff` etc. — os achados são esperados. Use a lista como estudo: para cada header, entenda qual ataque ele mitiga (clickjacking, MIME sniffing, vazamento de referrer...).

## 3. Endureça um app seu e compare

Pegue um projeto seu (ex.: uma API local), adicione os headers recomendados, rode de novo e veja a pontuação subir. Guarde o antes/depois em JSON:

```bash
PYTHONPATH=src python -m lab_scanner --format json scan http://127.0.0.1:8000/ > antes.json
# ... ajuste os headers no seu app ...
PYTHONPATH=src python -m lab_scanner --format json scan http://127.0.0.1:8000/ > depois.json
```

## 4. Pratique detecção com o log de exemplo

```bash
PYTHONPATH=src python -m lab_scanner logs examples/sample-access.log
```

O log é sintético (IPs de documentação 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Identifique: quem parece estar tentando força bruta? Quem varreu rotas? Qual requisição pede um arquivo que nunca deveria ser exposto? Depois repita com o log real de um serviço seu.

## 5. Feche com o checklist

```bash
PYTHONPATH=src python -m lab_scanner checklist
```

Para cada categoria OWASP, marque o que a ferramenta cobriu e faça a revisão manual do restante no seu código. É essa parte manual que uma entrevista de segurança vai cobrar.
