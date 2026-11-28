/// A small in-memory cache for catalogue lookups.
///
/// Callers ignore: the value may be stale for up to [ttl].
class CatalogueCache {
  CatalogueCache({this.ttl = const Duration(minutes: 1)});

  final Duration ttl;
  final _entries = <String, _Entry>{};

  // Expired entries are dropped on read; callers ignore: errors are not cached.
  String? read(String key) {
    final entry = _entries[key];
    if (entry == null || DateTime.now().isAfter(entry.expires)) {
      _entries.remove(key);
      return null;
    }
    return entry.value;
  }

  void write(String key, String value) {
    _entries[key] = _Entry(value, DateTime.now().add(ttl));
  }
}

class _Entry {
  _Entry(this.value, this.expires);

  final String value;
  final DateTime expires;
}
