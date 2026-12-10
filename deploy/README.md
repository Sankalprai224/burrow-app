# Running your own server

You need a Linux server with a public IP and a domain name pointing at it
(tested on Ubuntu 24.04). It runs the control server (8080/tcp) and the relay
(8443/tcp and its UDP port), with PostgreSQL and Redis on localhost.

## 1. Packages and database
```sh
sudo apt update && sudo apt install -y postgresql redis-server certbot
sudo -u postgres createuser --pwprompt scale_user
sudo -u postgres createdb -O scale_user scale_db
sudo ./deploy/bind_localhost.sh
sudo ./deploy/setup_firewall.sh   # resets ufw; read it first
```
Also allow the relay's UDP port (`sudo ufw allow 8443/udp` by default).
The control server creates its tables when it first starts.

## 2. Build and copy
```sh
GOOS=linux GOARCH=amd64 go build -o control-plane .
GOOS=linux GOARCH=amd64 go build -o relay ./cmd/relay
scp control-plane relay deploy/*.service user@your-server:
```
The service files expect the binaries in `/home/ubuntu` and run as `ubuntu`;
edit them if yours differ.

## 3. TLS certificate
Clients check the certificate, so use a real one for your domain:
```sh
sudo ufw allow 80/tcp   # certbot checks the domain on this port
sudo certbot certonly --standalone -d vpn.example.com
sudo install -o ubuntu -m 600 /etc/letsencrypt/live/vpn.example.com/fullchain.pem /home/ubuntu/cert.pem
sudo install -o ubuntu -m 600 /etc/letsencrypt/live/vpn.example.com/privkey.pem /home/ubuntu/key.pem
```
Repeat the two `install` commands and restart the services after each renewal.

## 4. Secrets
Run `go run ./cmd/relaykeys` for the relay key pair, then create two
`root:root`, mode `0600` files. See [`.env.example`](../.env.example).

`/etc/scale/control.env`
```sh
JWT_SECRET=      # openssl rand -hex 32
DEVICE_AUTH_SECRET=   # openssl rand -hex 32
DATABASE_URL=postgres://scale_user:PASSWORD@127.0.0.1:5432/scale_db?sslmode=disable
REDIS_ADDR=127.0.0.1:6379
RELAY_TOKEN_KEY=
CONTROL_TLS=1
```

`/etc/scale/relay.env`
```sh
RELAY_TOKEN_PUBKEY=
```

## 5. Start
```sh
sudo mv scale-*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now scale-control scale-relay
./deploy/smoke_test.sh vpn.example.com   # creates a test account
```

After creating your accounts, add `REGISTRATION=closed` to `control.env` and
restart `scale-control` so nobody else can sign up.

## 6. Connect
```sh
burrow login --server https://vpn.example.com:8080 --relay wss://vpn.example.com:8443/derp
```
