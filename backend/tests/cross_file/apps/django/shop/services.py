from django.db import connection

from shop.models import Product


def search(term):
    return Product.objects.raw("SELECT * FROM shop_product WHERE name = '%s'" % term)  # VULN:CWE-89


def search_safe(term):
    with connection.cursor() as cursor:
        cursor.execute("SELECT * FROM shop_product WHERE name = %s", [term])
        return cursor.fetchall()
