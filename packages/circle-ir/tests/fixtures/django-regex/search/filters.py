# Maps a query token such as `title ~ ^a+$` to a lookup.
LOOKUPS = {
    ':': 'icontains',
    '=': 'exact',
    '~': 'regex',
}


def parse_filter(text):
    field, token, value = text.split(' ', 2)
    return field, LOOKUPS[token], value
