### Quick Start Guide

1.  **Preparation**: Make sure all your source files (`icmp_redirect.cpp`, `pharm_attack.cpp`, and `firewall.sh`) are in the same folder as the `Makefile`.
2.  **Build**:
    ```bash
    make clean
    make
    make setup
    ```
3.  **Execute Task 1 & 2**: Run the redirector in one terminal to force the victim's traffic through your machine.
    ```bash
    sudo ./icmp_redirect 8.8.8.8 enp0s3
    ```
4.  **Execute Task 3**: Run the pharming attack in a second terminal to begin spoofing the DNS queries.
    ```bash
    sudo ./pharm_attack
    ```
    
5.  **Execute Task 4**: Run the main.py in a third terminal to begin spoofing the DNS queries agaunst Doh.
    ```bash
    sudo apt update
    sudo apt install python3-quart python3-httpx -y
    sudo uv run --with quart --with httpx python3 doh.py
