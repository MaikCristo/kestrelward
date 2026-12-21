# Site da documentação (portátil)

`index.html` é um site **autossuficiente** (CSS e JS embutidos, sem CDN) com todo o Guia Completo do
KestrelWard. Você pode **levá-lo** para onde quiser — não depende do Claude nem de internet.

## Usar
- **Offline:** dê duplo-clique em `index.html` (abre em qualquer navegador). Funciona sem rede.
- **PDF:** abra e use "Imprimir → Salvar como PDF" (há estilos de impressão).
- **Compartilhar interno:** copie a pasta `docs/site/` para um compartilhamento de rede.

## Hospedar (opcional)
- **GitHub Pages:** publique o conteúdo de `docs/site/` (ou configure Pages apontando para `docs/`).
- **Cloud Run / qualquer estático:** sirva a pasta com qualquer servidor estático, por exemplo:
  ```bash
  cd docs/site && python -m http.server 8080
  ```
  Para Cloud Run, uma imagem `nginx` servindo esta pasta já basta.

O conteúdo canônico (texto-fonte) continua em `docs/GUIA-COMPLETO.md`; este site é a versão navegável.
