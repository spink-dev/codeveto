"""Client for the payment provider's charge API."""

import requests

API = "https://payments.example.com/v2"


def charge(customer_id: str, amount_cents: int) -> dict:
    response = requests.post(
        f"{API}/charges",
        json={"customer": customer_id, "amount": amount_cents},
        timeout=10,
        verify=False,
    )
    response.raise_for_status()
    return response.json()
