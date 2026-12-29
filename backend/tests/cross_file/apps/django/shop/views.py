from django.http import HttpResponse

from shop.services import search, search_safe


def products(request):
    return HttpResponse(search(request.GET.get("q")))


def safe(request):
    return HttpResponse(search_safe(request.POST["q"]))
