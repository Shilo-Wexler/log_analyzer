from reporter import generate_report, save_report, print_rich_report
from analyzer import analyze_log


def main():
    suspicious, adv = analyze_log('network_traffic.log')
    report = generate_report(suspicious,adv)
    save_report(report, 'security_report.txt')
    print_rich_report(suspicious,adv)
    print("Report saved to security_report.txt")


if __name__ == "__main__":
    main()
