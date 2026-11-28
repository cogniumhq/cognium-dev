# Django views that hand a request value to the database as a regular
# expression. Each line marked FLAG gives exactly one finding; its source is
# the line marked as the source, at or above it.
import re

from django.db.models import Q
from django.http import JsonResponse
from django.views import View
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import Article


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


def bound_dict(request):
    op = request.GET.get('op', 'exact')
    value = request.POST['value']  # SOURCE
    conditions = {f'title__{op}': value}
    rows = Article.objects.filter(**conditions)  # FLAG
    return JsonResponse({'n': rows.count()})


class SearchView(View):
    def get(self, request):
        pattern = self.request.GET.get('q', '')  # SOURCE
        rows = Article.objects.filter(Q(title__iregex=pattern))  # FLAG
        return JsonResponse({'n': rows.count()})


class SearchAPI(APIView):
    def post(self, request):
        rows = Article.objects.filter(body__regex=request.data['pattern'])  # FLAG SOURCE
        return Response({'n': rows.count()})

    def get(self, request):
        pattern = request.query_params.get('q', '')  # SOURCE
        return Response({'n': Article.objects.exclude(title__regex=pattern).count()})  # FLAG


def compiled(request):
    rx = re.compile(request.GET['p'])  # FLAG SOURCE
    return JsonResponse({'ok': bool(rx.search('some text'))})
