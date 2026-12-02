# Request values in Django lookups that cannot choose a regular expression, and
# lookup names the detector does not follow (a table, a helper). No finding.
import re

from django.db.models import Q
from django.http import JsonResponse
from django.views import View

from .models import Article

LOOKUPS = {'has': 'icontains', 'is': 'exact', 'starts': 'istartswith'}


def escaped(request):
    rows = Article.objects.filter(title__regex=re.escape(request.GET.get('q', '')))
    return JsonResponse({'n': rows.count()})


def escaped_search(request):
    found = re.search(re.escape(request.GET['p']), 'some text')
    return JsonResponse({'ok': bool(found)})


def tabled(request):
    op = LOOKUPS.get(request.GET.get('op', 'is'), 'exact')
    value = request.GET.get('value', '')
    rows = Article.objects.filter(Q(**{f'title__{op}': value}))
    return JsonResponse({'n': rows.count()})


def allowed(request):
    op = request.GET.get('op', 'exact')
    if op not in ('exact', 'icontains', 'istartswith'):
        op = 'exact'
    rows = Article.objects.filter(**{f'title__{op}': request.GET.get('value', '')})
    return JsonResponse({'n': rows.count()})


def constant_pattern(request):
    rows = Article.objects.filter(title__regex=r'^[A-Z][a-z]+$', author=request.GET.get('a'))
    return JsonResponse({'n': rows.count()})


def contains(request):
    rows = Article.objects.filter(title__icontains=request.GET.get('q', ''))
    return JsonResponse({'n': rows.count()})


def constant_value(request):
    op = request.GET.get('op', 'exact')
    rows = Article.objects.filter(**{f'title__{op}': 'news'})
    return JsonResponse({'n': rows.count()})


def parsed(request):
    field, op, value = parse_filter(request.GET.get('f', ''))
    rows = Article.objects.filter(Q(**{f'{field}__{op}': value}))
    return JsonResponse({'n': rows.count()})


def parse_filter(text):
    field, token, value = text.split(' ', 2)
    return field, LOOKUPS[token], value


class EscapedView(View):
    def get(self, request):
        pattern = re.escape(self.request.GET.get('q', ''))
        return JsonResponse({'n': Article.objects.filter(title__regex=pattern).count()})
