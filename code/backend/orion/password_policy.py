COMMON = {"password", "password123", "123456789012", "qwertyuiop12", "admin123456", "letmein12345", "welcome12345"}


def validate_password(pw: str, *, email: str = "", username: str = "") -> list[str]:
    problems: list[str] = []
    if len(pw) < 12:
        problems.append("Use at least 12 characters.")
    if len(pw) > 128:
        problems.append("Use at most 128 characters.")
    classes = sum([
        any(c.islower() for c in pw),
        any(c.isupper() for c in pw),
        any(c.isdigit() for c in pw),
        any(not c.isalnum() for c in pw),
    ])
    if classes < 3:
        problems.append("Mix at least 3 of: lowercase, uppercase, digits, symbols.")
    low = pw.lower()
    for part in (username, email.split("@")[0] if email else ""):
        if len(part) >= 3 and part.lower() in low:
            problems.append("Do not include your username or email name.")
            break
    if low in COMMON:
        problems.append("This password is too common.")
    return problems
