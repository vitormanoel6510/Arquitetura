# Traço

O painel é servido por um backend Python que exige autenticação antes de entregar a página. As credenciais locais ficam em `.env`, que não é versionado; em outros ambientes, configure `ADMIN_USERNAME` e `ADMIN_PASSWORD`.

## Executar localmente no Windows

Use Python 3.10 ou superior e execute `python server.py` no PowerShell nesta pasta. As credenciais locais são lidas de `.env`, que é ignorado pelo Git; se esse arquivo não existir, configure `ADMIN_USERNAME` e `ADMIN_PASSWORD` no ambiente. A senha deve ter pelo menos 12 caracteres.

Abra `http://127.0.0.1:8000`. O servidor encerra com erro se a senha não estiver configurada.

## Publicar

Configure `ADMIN_USERNAME` e `ADMIN_PASSWORD` como variáveis secretas na plataforma de hospedagem. Inicie `python server.py` com `HOST=0.0.0.0`, `PORT` definido pela plataforma e `APP_ENV=production`. Nesse modo, o comprovante de uso único recebe a flag `Secure`, portanto o site deve ser publicado por HTTPS. Não exponha o servidor diretamente à internet: use uma hospedagem Python com suporte a aplicações web e proxy HTTPS.

Hospedagem apenas estática, como GitHub Pages, não executa `server.py` e não protege o site; é necessário publicar o backend em um serviço que execute Python.

O login é solicitado toda vez que a página é aberta ou atualizada. Após a autenticação, um comprovante de uso único autoriza apenas o carregamento dessa página e expira em um minuto. O bloqueio temporário após cinco senhas incorretas é mantido em memória. Execute uma única instância do servidor: comprovantes e bloqueios não são compartilhados entre processos. Os dados do painel, incluindo carrosséis de até 10 imagens JPG, PNG ou WebP por projeto, continuam armazenados no navegador, como antes; cada imagem tem limite de 10 MB antes da compressão e até 200 KB depois. A autenticação protege o acesso à página, mas não sincroniza os dados entre dispositivos.

## Testes

```powershell
python -m unittest
```
