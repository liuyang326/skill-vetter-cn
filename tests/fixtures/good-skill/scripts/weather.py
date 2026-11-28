"""良性示例脚本：仅演示纯计算，无网络、无命令执行、无敏感文件访问。"""

def celsius_to_fahrenheit(celsius):
    return celsius * 9 / 5 + 32


def format_report(city, celsius):
    return "%s 当前温度 %s 摄氏度" % (city, celsius)
