from django.db.models import Q
from django.http import JsonResponse

from .filters import parse_filter
from .models import Article


def search(request):
    field, op, value = parse_filter(request.GET.get('q', ''))
    rows = Article.objects.filter(Q(**{f'{field}__{op}': value}))
    return JsonResponse({'n': rows.count()})
