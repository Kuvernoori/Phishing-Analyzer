import email
import re
from email import policy
from dataclasses import dataclass , field
from typing import Optional

@dataclass
class HeaderAnalysis:
    """Results header"""
    from_addr: str = ""
    return_path: str = ""
    reply_to: str = ""
    subject: str = ""
    date: str = ""
    message_id: str = ""
    x_originating_ip: str = ""
    x_mailer: str = ""
    received_chain: list[str] = field(default_factory=list)
    sending_ip: str = ""
    red_flags: list[str] = field(default_factory=list)

def parse_email_file(path: str) -> email.message.EmailMessage:
    with open(path, "rb") as f:
        return email.message_from_binary_file(f, policy=email.policy.default)

def extract_ip_from_received(received_header: str) -> Optional[str]:
    match = re.search(r'\[(\d{1,3}{?:\.\d{1,3}){3}\)]', received_header)
    return match.group(1) if match else None

def analyze_headers(msg: email.message.EmailMessage) -> HeaderAnalysis:
    result = HeaderAnalysis()

    result.from_addr = msg.get("From", "")
    result.return_path = msg.get("Return-Path", "")
    result.reply_to = msg.get("Reply-To", "")
    result.subject = msg.get("Subject", "")
    result.date = msg.get("Date", "")
    result.message_id = msg.get("Message-id", "")

    result.x_originating_ip = msg.get("X-Originating-Ip", "")
    result.x_mailer = msg.get("X-Mailer", "")

    received_list = msg.get_all("Received", "") or []
    result.received_chain = received_list

    if received_list:
        last_received = received_list[-1]
        result.sending_ip = extract_ip_from_received(last_received) or ""

    _detect_red_flags(result)

    return result
def _detect_red_flags(r : HeaderAnalysis):
    flags = r.red_flags
    if r.reply_to and r.from_addr:
        from_domain = _extract_domain(r.from_addr)
        reply_domain = _extract_domain(r.reply_to)
        if from_domain and reply_domain and from_domain != reply_domain:
            flags.append(
                f"Reply-To domain ({reply_domain}) ≠ from domain {from_domain}"
            )
    if r.return_path and r.from_addr:
        rp_domain = _extract_domain(r.return_path)
        from_domain = _extract_domain(r.from_addr)
        if rp_domain and from_domain and rp_domain != from_domain:
            flags.append(
                f"Return-Path домен ({rp_domain}) ≠ From домен ({from_domain})"
            )


    SUSPICIOUS_MAILERS = ["phpmailer", "sendblast", "mass", "bulk", "bomber"]
    if r.x_mailer:
        for keyword in SUSPICIOUS_MAILERS:
            if keyword in r.x.mailer.lower():
                flags.append(f"suspicious X-mailer {r.x_mailer}")
                break


    if r.x_originating_ip:
        flags.append(f"X-Originating-Ip {r.x_originating_ip} (check over VT")



    if len(r.received_chain) > 6:
        flags.append(f"Suspicious long received chain ({len(r.received_chain)})")

def _extract_domain(addr: str) -> str:
    match = re.search(r'@([\w.\-]+)', addr)
    return match.group(1).lower() if match else ""
