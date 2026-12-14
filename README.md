# Traço

O painel é servido por um backend Python que exige autenticação antes de entregar a página. O usuário padrão é `admin`; a senha não é definida no código e deve ser configurada no ambiente em que o servidor será executado.

## Executar localmente no Windows

Use Python 3.10 ou superior e execute `python server.py` no PowerShell nesta pasta. As credenciais locais são lidas de `.env`, que é ignorado pelo Git; se esse arquivo não existir, configure `ADMIN_USERNAME` e `ADMIN_PASSWORD` no ambiente. A senha deve ter pelo menos 12 caracteres.

Abra `http://127.0.0.1:8000`. O servidor encerra com erro se a senha não estiver configurada.

## Publicar

Configure `ADMIN_USERNAME` e `ADMIN_PASSWORD` como variáveis secretas na plataforma de hospedagem. Inicie `python server.py` com `HOST=0.0.0.0`, `PORT` definido pela plataforma e `APP_ENV=production`. Nesse modo, o cookie de sessão recebe a flag `Secure`, portanto o site deve ser publicado por HTTPS. Não exponha o servidor diretamente à internet: use uma hospedagem Python com suporte a aplicações web e proxy HTTPS.

Hospedagem apenas estática, como GitHub Pages, não executa `server.py` e não protege o site; é necessário publicar o backend em um serviço que execute Python.

As sessões expiram após oito horas e são invalidadas ao reiniciar o servidor. O bloqueio temporário após cinco senhas incorretas é mantido em memória. Execute uma única instância do servidor: sessões e bloqueios não são compartilhados entre processos. Os dados do painel continuam armazenados no navegador, como antes; a autenticação protege o acesso à página, mas não sincroniza os dados entre dispositivos.

## Testes

```powershell
python -m unittest
```
