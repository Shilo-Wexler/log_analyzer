from analyzer import stats, HIGH_RISK
from rich.console import Console
from rich.panel import Panel
from typing import Any
from rich.table import Table
from rich import box

def generate_report(suspicious_dict: dict[str,list[str]], adv_dict: dict[str, Any])->str:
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
    report += f"Advanced Statistical Analysis: \n"
    mean, (low,high) = adv_dict['confidence_interval']
    m, b = adv_dict['linear_regression']
    peak_h = adv_dict.get('peak_hour', 0)
    trend = "Increasing" if m > 0 else "Decreasing"
    report += f"- Traffic Trend: {trend} (Slope: {m:.2f}) \n"
    report += f"- Peak Traffic Hour: {peak_h:02d}:00 \n"
    report += f"- Mean Packet Size: {mean:.2f} byte \n"
    report += f"- Normal Range (95% CI): {low:.2f} to {high:.2f} byte \n"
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

def print_rich_report(suspicious_dict: dict[str,list[str]], adv_dict:dict[str, Any])->None:
    console = Console(force_terminal=True)
    mean, (low, high) = adv_dict['confidence_interval']
    m, b = adv_dict['linear_regression']
    trend_color = "green" if m <= 0 else "bold red"
    trend_text = "Increasing" if m > 0 else "Decreasing"
    peak_h = adv_dict.get('peak_hour', 0)
    stats_info = (
        f"[bold blue]Mean Packet Size:[/bold blue] {mean:.2f} bytes \n"
        f"[bold blue]Normal Range (95% CI):[/bold blue] {low:.2f} to {high:.2f} bytes \n"
        f"[bold blue]Traffic Trend:[/bold blue] [{trend_color}]{trend_text}[/{trend_color}] (Slope: {m:.4f})\n"
        f"[bold blue]Peak Traffic Hour:[/bold blue] {peak_h:02d}:00  \n"
    )
    console.print(Panel(stats_info, title="[bold white]Advanced Statistical Analysis[/bold white]", border_style="blue"))
    table = Table(title= "Cyber Security Report - Suspicious IPs", box=box.DOUBLE_EDGE, header_style="bold cyan")
    table.add_column("IP address", style="cyan", justify="center")
    table.add_column("Count", justify="center")
    table.add_column("Violations", style="magenta")
    table.add_column("Risk Level", justify="center")
    for ip, violations in suspicious_dict.items():
        count = len(violations)
        if count >= HIGH_RISK:
            risk_text = "[bold red]HIGH[/bold red]"
            violations_str = f"[red]{','.join(violations)}[/red]"
            ip_display = f"[bold red]{ip}[/bold red]"
        else:
            risk_text = "[yellow]MEDIUM[/yellow]"
            violations_str = f"[yellow]{','.join(violations)}[/yellow]"
            ip_display = f"[yellow]{ip}[/yellow]"
        table.add_row(ip_display, str(count), violations_str, risk_text)

    console.print(table)
    console.print(f"[dim]Total logs processed: {stats['total_logs']}[dim]\n")











