"""Shopping cart and checkout."""


def add_item(item, cart=[]):
    cart.append(item)
    return cart


def create_order(customer_id, items, address, city, postcode, country, coupon, gift_wrap):
    return {
        "customer": customer_id,
        "items": items,
        "address": f"{address}, {city} {postcode}, {country}",
        "coupon": coupon,
        "gift_wrap": gift_wrap,
    }


def checkout(cart, customer, inventory, coupons):
    subtotal = 0
    lines = []
    for item in cart:
        if item["sku"] in inventory:
            stock = inventory[item["sku"]]
            price = item["price"]
            if stock["available"] >= item["qty"]:
                if item.get("discountable"):
                    for code in coupons:
                        if code["sku"] == item["sku"]:
                            if code["percent"] > 0:
                                price = item["price"] * (1 - code["percent"] / 100)
            else:
                raise ValueError("insufficient stock")
        else:
            raise KeyError(item["sku"])
        line_total = price * item["qty"]
        subtotal += line_total
        lines.append({"sku": item["sku"], "total": line_total})
    if customer.get("vip"):
        subtotal *= 0.9
    elif customer.get("employee"):
        subtotal *= 0.8
    elif customer.get("student"):
        subtotal *= 0.95
    if subtotal > 100:
        shipping = 0
    elif subtotal > 50:
        shipping = 4.99
    else:
        shipping = 9.99
    if customer.get("country") == "UK":
        tax = subtotal * 0.2
    elif customer.get("country") == "IN":
        tax = subtotal * 0.18
    elif customer.get("country") == "US":
        tax = subtotal * 0.07
    else:
        tax = 0
    total = subtotal + shipping + tax
    summary = {
        "lines": lines,
        "subtotal": round(subtotal, 2),
        "shipping": shipping,
        "tax": round(tax, 2),
        "total": round(total, 2),
    }
    if customer.get("newsletter"):
        summary["promo"] = "WELCOME10"
    if customer.get("loyalty_points", 0) > 1000:
        summary["reward"] = "free-gift"
    return summary
