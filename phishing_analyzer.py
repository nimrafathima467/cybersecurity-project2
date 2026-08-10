import re

# Keywords that create urgency, fear, or authority pressure
SUSPICIOUS_KEYWORDS = [
    "urgent", "immediately", "verify your account", "suspended",
    "click here", "confirm your password", "act now", "limited time",
    "bank details", "wire transfer", "gift card", "strictly confidential",
    "unusual activity", "locked", "update billing", "security alert",
    "winner", "claim your prize", "otp", "one time password"
]

# Common patterns for suspicious/lookalike links
def find_links(text):
    return re.findall(r'https?://[^\s]+', text)

def analyze_links(links):
    flags = []
    for link in links:
        domain = re.sub(r'https?://', '', link).split('/')[0]

        if re.search(r'\d+\.\d+\.\d+\.\d+', domain):
            flags.append(f"Suspicious: IP address used instead of domain -> {link}")
        if len(domain.split('.')) > 3:
            flags.append(f"Suspicious: Nested/long subdomain (possible subdomain trap) -> {link}")
        if '-' in domain and any(word in domain for word in ["secure", "login", "update", "verify", "account"]):
            flags.append(f"Suspicious: Combosquatting pattern -> {link}")
        if re.search(r'(paypa1|amaz0n|micros0ft|g00gle)', domain, re.IGNORECASE):
            flags.append(f"Suspicious: Typosquatting pattern -> {link}")
    return flags

def analyze_sender(sender_display, sender_email):
    flags = []
    if sender_display and sender_email:
        # crude check: does display name mismatch actual domain?
        common_domains = ["gmail.com", "yahoo.com", "outlook.com"]
        if any(domain in sender_email.lower() for domain in common_domains) and \
           any(term in sender_display.lower() for term in ["ceo", "support", "admin", "hr", "it security", "bank"]):
            flags.append(f"Suspicious: Sender display name '{sender_display}' does not match public email domain '{sender_email}'")
    return flags

def analyze_keywords(text):
    found = []
    text_lower = text.lower()
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in text_lower:
            found.append(keyword)
    return found

def classify(red_flag_count):
    if red_flag_count == 0:
        return "SAFE -> Close"
    elif red_flag_count <= 2:
        return "SUSPICIOUS -> Warn User"
    else:
        return "MALICIOUS -> Block Domain & Escalate"

def main():
    print("=== Phishing Awareness Analyzer ===\n")

    sender_display = input("Enter sender display name (e.g., 'CEO Name'): ")
    sender_email = input("Enter sender email address: ")
    subject = input("Enter email subject: ")
    body = input("Paste email body text: ")

    full_text = subject + " " + body
    links = find_links(body)

    keyword_flags = analyze_keywords(full_text)
    link_flags = analyze_links(links)
    sender_flags = analyze_sender(sender_display, sender_email)

    all_flags = sender_flags + link_flags + [f"Suspicious keyword found: '{k}'" for k in keyword_flags]

    print("\n--- Analysis Report ---")
    print(f"Sender: {sender_display} <{sender_email}>")
    print(f"Subject: {subject}")
    print(f"Links found: {links if links else 'None'}")

    print("\nRed Flags Identified:")
    if all_flags:
        for i, flag in enumerate(all_flags, 1):
            print(f"  {i}. {flag}")
    else:
        print("  None found.")

    verdict = classify(len(all_flags))
    print(f"\nVerdict: {verdict}")

if __name__ == "__main__":
    main()