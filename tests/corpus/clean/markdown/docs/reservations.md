Reservations
============

A reservation holds stock for an order until it is paid or expires.

How it works
------------

1. The checkout calls `reserve_all` with every order line.
2. Each line is reserved inside one transaction; if any line fails, the whole
   order is rolled back.
3. Unpaid reservations expire after 30 minutes and the sweeper releases them.

> **Note:** a reservation never moves stock between warehouses.

Example request:

```http
POST /reservations HTTP/1.1
Content-Type: application/json

{"order": "A-1001", "lines": [{"sku": "tea", "quantity": 2}]}
```

Merge conflicts in the stock file look like this and must be resolved by hand:

```text
<<<<<<< ours
tea,12
=======
tea,10
>>>>>>> theirs
```

See also the [operations guide](operations.md) and the 🧑‍🔧 on-call notes.
