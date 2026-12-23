import 'dart:collection';

class _CacheEntry<V> {
  _CacheEntry({required this.value, required this.expiresAt});

  final V value;
  final DateTime expiresAt;
}

/// Bounded LRU cache with per-entry time-to-live (TTL) expiration.
class TtlCache<K, V> {
  TtlCache({
    required this.maxEntries,
    required this.defaultTtl,
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now {
    if (maxEntries <= 0) {
      throw ArgumentError.value(maxEntries, 'maxEntries', 'Must be > 0.');
    }
    if (defaultTtl <= Duration.zero) {
      throw ArgumentError.value(
        defaultTtl,
        'defaultTtl',
        'Must be > Duration.zero.',
      );
    }
  }

  final int maxEntries;
  final Duration defaultTtl;
  final DateTime Function() _clock;

  final LinkedHashMap<K, _CacheEntry<V>> _entries =
      LinkedHashMap<K, _CacheEntry<V>>();

  /// Current number of live (non-expired) entries stored in the cache.
  int get length {
    _purgeExpired(_clock());
    return _entries.length;
  }

  /// Retrieves the cached value for [key], returning `null` if absent or
  /// expired. Refreshes LRU recency on hit without mutating the stored value.
  V? get(K key) {
    final entry = _entries.remove(key);
    if (entry == null) {
      return null;
    }
    if (!_clock().isBefore(entry.expiresAt)) {
      return null;
    }
    _entries[key] = entry;
    return entry.value;
  }

  /// Returns `true` if [key] is present and not expired.
  bool containsKey(K key) {
    final entry = _entries[key];
    if (entry == null) {
      return false;
    }
    if (!_clock().isBefore(entry.expiresAt)) {
      _entries.remove(key);
      return false;
    }
    return true;
  }

  /// Stores [value] under [key] with optional override [ttl], evicting the
  /// least-recently-used entry if the cache is at [maxEntries].
  void set(K key, V value, {Duration? ttl}) {
    final effectiveTtl = ttl ?? defaultTtl;
    if (effectiveTtl <= Duration.zero) {
      throw ArgumentError.value(
        effectiveTtl,
        'ttl',
        'Must be > Duration.zero.',
      );
    }
    final now = _clock();
    _entries.remove(key);
    if (_entries.length >= maxEntries) {
      _purgeExpired(now);
    }
    if (_entries.length >= maxEntries) {
      _entries.remove(_entries.keys.first);
    }
    _entries[key] = _CacheEntry<V>(
      value: value,
      expiresAt: now.add(effectiveTtl),
    );
  }

  /// Removes [key] and returns its value if present and not expired.
  V? remove(K key) {
    final entry = _entries.remove(key);
    if (entry == null || !_clock().isBefore(entry.expiresAt)) {
      return null;
    }
    return entry.value;
  }

  /// Removes all entries whose key is a [String] starting with [prefix].
  /// Returns the number of entries removed.
  int invalidatePrefix(String prefix) {
    final keysToRemove = <K>[];
    for (final key in _entries.keys) {
      if (key is String && key.startsWith(prefix)) {
        keysToRemove.add(key);
      }
    }
    for (final key in keysToRemove) {
      _entries.remove(key);
    }
    return keysToRemove.length;
  }

  /// Removes all entries from the cache.
  void clear() => _entries.clear();

  void _purgeExpired(DateTime now) {
    final expiredKeys = <K>[];
    for (final entry in _entries.entries) {
      if (!now.isBefore(entry.value.expiresAt)) {
        expiredKeys.add(entry.key);
      }
    }
    for (final key in expiredKeys) {
      _entries.remove(key);
    }
  }
}
