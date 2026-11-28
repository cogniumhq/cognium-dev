# Maps a query token to a lookup; no token selects a regular expression.
LOOKUPS = {
    ':': 'icontains',
    '=': 'exact',
    '^': 'istartswith',
}


def parse_filter(text):
    field, token, value = text.split(' ', 2)
    return field, LOOKUPS[token], value
