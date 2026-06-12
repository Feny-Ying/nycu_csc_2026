#!/bin/bash
# firewall.sh
sudo systemctl stop nginx
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A PREROUTING -p tcp -d 10.0.2.11 --dport 443 -j REDIRECT --to-port 4443
sudo iptables -t nat -A PREROUTING -p tcp -d 10.0.2.15 --dport 443 -j REDIRECT --to-port 5443
sudo iptables -I FORWARD -p udp --dport 53 -j NFQUEUE --queue-num 1
sudo iptables -I FORWARD -p udp --sport 53 -j NFQUEUE --queue-num 1
sudo iptables -A INPUT -p tcp --dport 443 -j ACCEPT
