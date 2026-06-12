# Compiler and Flags
CXX      = g++
LIBS     = -lnetfilter_queue

# Target Binaries
TARGETS  = icmp_redirect pharm_attack

# Source Files
ICMP_SRC  = icmp_redirect.cpp
PHARM_SRC = pharm_attack.cpp

# Default Rule: Build all tools
all: $(TARGETS)

# Rule for ICMP Redirect tool
icmp_redirect: $(ICMP_SRC)
	$(CXX) $(ICMP_SRC) -o icmp_redirect

# Rule for Pharming Attack tool
pharm_attack: $(PHARM_SRC)
	$(CXX) $(PHARM_SRC) -o pharm_attack $(LIBS)

# Cleanup rule
clean:
	rm -f $(TARGETS)
	@echo "Cleaned up binaries."

# Helper to set permissions for the firewall script
setup:
	chmod +x firewall.sh
	@echo "Firewall script permissions updated."

.PHONY: all clean setup
