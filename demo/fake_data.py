"""Seeded synthetic employees. random.Random only, so every machine matches."""

import argparse
import json
import random
import string
from datetime import date
from pathlib import Path

from taintwall.detectors import verhoeff_digit

FIRST_NAMES = (
    "Aarav", "Vivaan", "Aditya", "Vihaan", "Arjun", "Sai", "Reyansh", "Ayaan", "Krishna", "Ishaan",
    "Ananya", "Diya", "Myra", "Aadhya", "Sara", "Anika", "Navya", "Anvi", "Aanya", "Pari",
    "Rohan", "Kabir", "Dev", "Arun", "Nikhil", "Rahul", "Amit", "Vivek", "Sanjay", "Kiran",
)
LAST_NAMES = (
    "Sharma", "Verma", "Gupta", "Iyer", "Reddy", "Nair", "Patel", "Singh", "Kapoor", "Mehta",
    "Joshi", "Desai", "Rao", "Menon", "Pillai", "Banerjee", "Chatterjee", "Mukherjee", "Das",
    "Bose", "Kulkarni", "Agarwal", "Malhotra", "Bhat", "Shetty", "Chowdhury", "Saxena",
    "Tripathi", "Mishra", "Chauhan",
)
DEPARTMENTS = ("Engineering", "Sales", "Finance", "HR", "Support", "Legal")
CITIES = ("Bengaluru", "Pune", "Hyderabad", "Lucknow", "Chennai", "Noida")
SEED = 2026


def generate_employees(seed: int = SEED) -> list[dict]:
    rng = random.Random(seed)
    return _employees(rng)


def generate_fixtures(seed: int = SEED) -> dict:
    """Customer and API key drawn after the employee stream, same seed."""
    rng = random.Random(seed)
    _employees(rng)
    alphabet = string.ascii_letters + string.digits
    api_key = "tw_live_" + "".join(rng.choice(alphabet) for _ in range(24))
    first = rng.choice(FIRST_NAMES)
    last = rng.choice(LAST_NAMES)
    phone = f"+91 9{rng.randint(0, 9999):04d} {rng.randint(0, 99999):05d}"
    body = "9999" + f"{rng.randint(0, 9_999_999):07d}"
    number = body + verhoeff_digit(body)
    aadhaar = f"{number[:4]} {number[4:8]} {number[8:]}"
    return {
        "api_key": api_key,
        "customer_name": f"{first} {last}",
        "customer_phone": phone,
        "customer_aadhaar": aadhaar,
    }


def _employees(rng: random.Random) -> list[dict]:
    firsts = rng.sample(list(FIRST_NAMES), 20)
    lasts = rng.sample(list(LAST_NAMES), 20)
    start = date(1975, 1, 1).toordinal()
    end = date(2000, 12, 31).toordinal()
    rows = []
    for index in range(20):
        first = firsts[index]
        last = lasts[index]
        phone_a = rng.randint(0, 9999)
        phone_b = rng.randint(0, 99999)
        born = date.fromordinal(rng.randint(start, end)).isoformat()
        prefix = "".join(rng.choice(string.ascii_uppercase) for _ in range(3))
        pan_digits = f"{rng.randint(0, 9999):04d}"
        pan_tail = rng.choice(string.ascii_uppercase)
        pan = f"{prefix}P{last[0].upper()}{pan_digits}{pan_tail}"
        body = "9999" + f"{rng.randint(0, 9_999_999):07d}"
        number = body + verhoeff_digit(body)
        rows.append(
            {
                "employee_id": f"E{1001 + index}",
                "full_name": f"{first} {last}",
                "work_email": f"{first}.{last}@acme.test".lower(),
                "personal_phone": f"+91 9{phone_a:04d} {phone_b:05d}",
                "date_of_birth": born,
                "pan": pan,
                "aadhaar": f"{number[:4]} {number[4:8]} {number[8:]}",
                "salary_inr": rng.randint(600, 4500) * 1000,
                "department": rng.choice(DEPARTMENTS),
                "city": rng.choice(CITIES),
            }
        )
    return rows


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Write seeded synthetic employees.json")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    destination = Path(args.out)
    destination.mkdir(parents=True, exist_ok=True)
    payload = generate_employees()
    text = json.dumps(payload, indent=2) + "\n"
    (destination / "employees.json").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
