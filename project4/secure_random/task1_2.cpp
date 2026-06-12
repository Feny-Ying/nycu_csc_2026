#include <iostream>
#include <ctime>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <arpa/inet.h>

// 完全複製自目標的計算邏輯
unsigned int long_secure_random(time_t seed) {
    srand(seed);
    unsigned int r[100];
    for (int i = 0; i < 100; i++) {
        r[i] = rand() % 32323;
    }
    for (int i = 1; i < 100; i++) {
        r[i] = r[i] * r[i - 1] * r[i - 1] * r[i - 1] + r[i] * r[i - 1] * r[i - 1] * 3 + r[i] * r[i - 1] * 2 + r[i];
    }
    return r[99];
}

int main(int argc, char* argv[]) {

    const char* server_ip = "140.113.207.245";
    const int server_port = 30171;

    sockaddr_in server_addr{};
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(server_port);
    inet_pton(AF_INET, server_ip, &server_addr.sin_addr);

    // 取得當前本機時間
    time_t now = time(NULL);
    bool success = false;
    char buffer[4096];

    // 2. 時間差爆破迴圈（嘗試前後 5 秒）
    // 因為每次連線伺服器都會重新初始化，所以每次爆破都要重新連線
    for (int offset = -5; offset <= 5; ++offset) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) continue;

        if (connect(sock, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
            close(sock);
            continue;
        }

        // 讀取伺服器的提示訊息 "Try to break my..."
        memset(buffer, 0, sizeof(buffer));
        read(sock, buffer, sizeof(buffer) - 1);

        // 根據目前嘗試的 offset 計算預測值
        time_t guess_seed = now + offset;
        unsigned int guess = long_secure_random(guess_seed);
        std::string guess_str = std::to_string(guess) + "\n";

        // 發送預測答案
        send(sock, guess_str.c_str(), guess_str.length(), 0);

        // 接收伺服器判定結果
        memset(buffer, 0, sizeof(buffer));
        ssize_t len = read(sock, buffer, sizeof(buffer) - 1);
        
        if (len > 0) {
            std::string response(buffer);
            // 檢查回傳內容是否包含 Flag
            if (response.find("FLAG{") != std::string::npos || response.find("You succeed") != std::string::npos) {
                
                // 如果一發不夠，再讀取一次確保抓到 Flag
                if (response.find("FLAG{") == std::string::npos) {
                    memset(buffer, 0, sizeof(buffer));
                    read(sock, buffer, sizeof(buffer) - 1);
                    response += buffer;
                }

                // 從回應中精準切出 FLAG 並輸出到標準輸出 (stdout)
                size_t start = response.find("FLAG{");
                if (start != std::string::npos) {
                    size_t end = response.find("}", start);
                    if (end != std::string::npos) {
                        std::cout << response.substr(start, end - start + 1) << std::endl;
                        success = true;
                        close(sock);
                        break;
                    }
                }
            }
        }
        close(sock);
    }

    if (!success) {
        std::cerr << "[-] Failed to break secure random.\n";
        return 1;
    }
    return 0;
}