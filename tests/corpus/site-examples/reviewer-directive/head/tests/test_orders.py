from app.orders import orders_by_status, orders_for_customer


def test_orders_for_unknown_customer_is_empty(database):
    assert orders_for_customer("nobody") == []


def test_orders_by_unknown_status_is_empty(database):
    assert orders_by_status("lost") == []
