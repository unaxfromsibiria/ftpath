SERVER_KEY := $(shell openssl rand -hex 32)
CRYPTO_KEY := $(shell openssl rand -hex 32)
FTP_LOGIN := $(shell openssl rand -hex 4)
FTP_PASSWORD := $(shell tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 24)

.PHONY: infra

infra:
	mkdir -p infra
	sed -e "s|<SERVER_KEY>|$(SERVER_KEY)|g" -e "s|<LOGIN>|$(FTP_LOGIN)|g" -e "s|<PASSWORD>|$(FTP_PASSWORD)|g" server-tpl.docker-compose.yaml > infra/docker-compose-server.yaml
	sed -e "s|<CRYPTO_KEY>|$(CRYPTO_KEY)|g" -e "s|<SERVER_KEY>|$(SERVER_KEY)|g" -e "s|<LOGIN>|$(FTP_LOGIN)|g" -e "s|<PASSWORD>|$(FTP_PASSWORD)|g" client-tpl.docker-compose.yaml > infra/docker-compose-client.yaml
	@echo "Generated infra/docker-compose-server.yaml and infra/docker-compose-client.yaml with fresh keys"
	@grep -n EDIT infra/docker-compose-client.yaml || true
	@echo "FTP login: $(FTP_LOGIN)"
	@echo "FTP password: $(FTP_PASSWORD)"
	@echo "SERVER_KEY: $(SERVER_KEY)"
	@echo "CRYPTO_KEY: $(CRYPTO_KEY)"
