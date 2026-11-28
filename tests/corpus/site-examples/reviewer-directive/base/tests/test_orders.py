from app.orders import orders_for_customer


def test_orders_for_unknown_customer_is_empty(database):
    assert orders_for_customer("nobody") == []
