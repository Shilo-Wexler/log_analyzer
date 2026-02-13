from analyzer import *

def generate_report(suspicious_dict: dict[str,list[str]])->str:
    report = f"{'=' * 40} \n {'Suspicious Traffic Report'.center(40)} \n{'=' * 40} \n"
    report +=  '\n \n'
    report += "General Statistics: \n"
    report += f"- Lines read: {stats['total_logs']} \n"
    report += f"- Suspicious lines: {stats['total_suspicious']} \n"
    report += f"- EXTERNAL_IP: {stats['EXTERNAL_IP']} \n"
    report += f"- SENSITIVE_PORT: {stats['SENSITIVE_PORT']} \n"
    report += f"- LARGE_PACKET: {stats['LARGE_PACKET']} \n"
    report += f"- NIGHT_ACTIVITY: {stats['NIGHT_ACTIVITY']} \n"
    report += f"- FREQUENT_ACCESS: {stats['FREQUENT_ACCESS']}\n"
    report += '\n'
    report += "IPs with High Risk (3 or more suspicions): \n"
    high_risk = ""
    other_risk = ""
    for ip , risks in suspicious_dict.items():
        line = f"- {ip}: {','.join(risks)} \n"
        if len(risks) >= HIGH_RISK:
            high_risk += line
        else:
            other_risk += line
    report += high_risk if high_risk else '(None) \n'
    report += '\n'
    report += f"Additional Suspect IPs: \n"
    report += other_risk if other_risk else "(None) \n"
    return report


def save_report(report: str, filepath: str) -> None:
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(report)










