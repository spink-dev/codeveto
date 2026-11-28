"""Template rendering with Python 3.14 template strings (PEP 750, PEP 758)."""

from html import escape
from string.templatelib import Interpolation, Template


def render_html(template: Template) -> str:
    parts: list[str] = []
    for item in template:
        if isinstance(item, Interpolation):
            parts.append(escape(str(item.value)))
        else:
            parts.append(item)
    return "".join(parts)


def product_card(name: str, price: str) -> str:
    return render_html(t"<li class='product'>{name}: {price}</li>")


def parse_quantity(raw: str) -> int | None:
    try:
        return int(raw)
    except ValueError, TypeError:
        return None
