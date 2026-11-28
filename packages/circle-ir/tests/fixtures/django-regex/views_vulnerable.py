# Django views that hand a request value to the database as a regular
# expression. Each line marked FLAG gives exactly one finding; its source is
# the line marked as the source, at or above it.
import re

from django.db.models import Q
from django.http import JsonResponse

from .models import Article

LOOKUPS = {'has': 'icontains', 'is': 'exact', 'like': 'regex'}


def by_title(request):
    rows = Article.objects.filter(title__regex=request.GET.get('q', ''))  # FLAG SOURCE
    return JsonResponse({'n': rows.count()})


def without_body(request):
    pattern = request.GET.get('pattern', '')  # SOURCE
    rows = Article.objects.exclude(body__iregex=pattern.strip())  # FLAG
    return JsonResponse({'n': rows.count()})


def lookup(request):
    field = request.GET.get('field', 'title')
    op = request.GET.get('op', 'exact')
    value = request.GET.get('value', '')  # SOURCE
    rows = Article.objects.filter(Q(**{f'{field}__{op}': value}))  # FLAG
    return JsonResponse({'n': rows.count()})


def tabled(request):
    op = LOOKUPS.get(request.GET.get('op', 'is'), 'exact')
    value = request.POST['value']  # SOURCE
    conditions = {f'title__{op}': value}
    rows = Article.objects.filter(**conditions)  # FLAG
    return JsonResponse({'n': rows.count()})


def parsed(request):
    field, op, value = parse_filter(request.GET.get('f', ''))  # SOURCE
    rows = Article.objects.filter(Q(**{f'{field}__{op}': value}))  # FLAG
    return JsonResponse({'n': rows.count()})


def compiled(request):
    rx = re.compile(request.GET['p'])  # FLAG SOURCE
    return JsonResponse({'ok': bool(rx.search('some text'))})


def parse_filter(text):
    field, token, value = text.split(' ', 2)
    return field, LOOKUPS[token], value
