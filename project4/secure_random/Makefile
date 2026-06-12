# 指定編譯器
CXX = g++

# 指定編譯參數 (可選：-Wall 顯示所有警告, -std=c++17 指定 C++ 版本)
CXXFLAGS = -Wall -std=c++17

# 目標執行檔名稱
TARGET = task1_2

# 預設動作：編譯出執行檔
all: $(TARGET)

# 編譯規則
$(TARGET): task1_2.cpp
	$(CXX) $(CXXFLAGS) task1_2.cpp -o $(TARGET)

# 清理編譯結果的動作
clean:
	rm -f $(TARGET)
