TARGET_DIR ?= /home/csc2026/112550077

# 增加 aes-tool 作為主要目標之一
all: install_deps aes-tool deploy

install_deps:
	@echo "Checking and installing dependencies..."
	@pip3 install paramiko --break-system-packages

# 指定從 /app/aes-tool.c 編譯出當前目錄下的 aes-tool
aes-tool: /app/aes-tool.c
	@echo "Compiling /app/aes-tool.c..."
	gcc -O3 /app/aes-tool.c -o aes-tool -lcrypto

deploy:
	@echo "Deploying to $(TARGET_DIR)..."
	@mkdir -p $(TARGET_DIR)
	@cp crack_attack.py $(TARGET_DIR)/crack_attack
	@cp attack_server.py $(TARGET_DIR)/attack_server
	@cp aes-tool $(TARGET_DIR)/aes-tool
	@chmod +x $(TARGET_DIR)/crack_attack
	@chmod +x $(TARGET_DIR)/attack_server
	@chmod +x $(TARGET_DIR)/aes-tool

clean:
	@echo "Cleaning up..."
	rm -f aes-tool

.PHONY: all install_deps deploy clean