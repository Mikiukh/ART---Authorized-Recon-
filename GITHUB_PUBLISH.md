# Publicar ART V7 no GitHub

Repositório sugerido:

```text
https://github.com/mikiukh/art-authorized-recon-tool
```

## 1. Criar repositório

No GitHub, crie um repositório chamado:

```text
art-authorized-recon-tool
```

## 2. Subir pelo terminal

Dentro da pasta `ART`:

```bash
git init
git add .
git commit -m "ART V7: CORS, frontend decode, deep routes and reports"
git branch -M main
git remote add origin https://github.com/mikiukh/art-authorized-recon-tool.git
git push -u origin main
```

Configure seu Git se ainda não tiver:

```bash
git config --global user.name "mikiukh"
git config --global user.email "pedwyz73@gmail.com"
```

## 3. Instalação por outras pessoas

Depois do push, qualquer pessoa poderá instalar assim:

```bash
pipx install git+https://github.com/mikiukh/art-authorized-recon-tool.git
art init
art version
```

Ou:

```bash
python3 -m pip install --user git+https://github.com/mikiukh/art-authorized-recon-tool.git
art init
```

## 4. Atualizar instalação

```bash
pipx upgrade art-authorized-recon-tool
```

ou:

```bash
python3 -m pip install --user --upgrade git+https://github.com/mikiukh/art-authorized-recon-tool.git
```
