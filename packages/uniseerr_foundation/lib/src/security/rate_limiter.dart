import 'dart:collection';

import '../errors/domain_errors.dart';
import 'proxy_trust.dart';

/// Bounded LRU sliding-window rate limiter.
///
/// When [normalizeIpKeys] is `true`, keys are normalized via
/// [normalizeRateLimitIp] so IPv6 `/64` allocations share a single bucket.
class BoundedRateLimiter {
  BoundedRateLimiter({
    required this.maxRequests,
    required this.window,
    this.maxBuckets = 10000,
    this.normalizeIpKeys = false,
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now {
    if (maxRequests <= 0) {
      throw ArgumentError.value(maxRequests, 'maxRequests', 'Must be > 0.');
    }
    if (window <= Duration.zero) {
      throw ArgumentError.value(window, 'window', 'Must be > Duration.zero.');
    }
    if (maxBuckets <= 0) {
      throw ArgumentError.value(maxBuckets, 'maxBuckets', 'Must be > 0.');
    }
  }

  final int maxRequests;
  final Duration window;
  final int maxBuckets;
  final bool normalizeIpKeys;
  final DateTime Function() _clock;

  final LinkedHashMap<String, Queue<DateTime>> _buckets =
      LinkedHashMap<String, Queue<DateTime>>();

  /// Number of currently tracked buckets.
  int get bucketCount => _buckets.length;

  /// Records a request against [rawKey] and throws [RateLimitError] when the
  /// sliding-window limit is exceeded.
  void check(String rawKey) {
    final key = normalizeIpKeys ? normalizeRateLimitIp(rawKey) : rawKey;
    final now = _clock().toUtc();
    final cutoff = now.subtract(window);

    var timestamps = _buckets.remove(key);
    if (timestamps == null) {
      if (_buckets.length >= maxBuckets) {
        _buckets.remove(_buckets.keys.first);
      }
      timestamps = Queue<DateTime>();
    } else {
      while (timestamps.isNotEmpty && !timestamps.first.isAfter(cutoff)) {
        timestamps.removeFirst();
      }
    }

    _buckets[key] = timestamps;

    if (timestamps.length >= maxRequests) {
      final retryAfter = timestamps.first.add(window).difference(now);
      throw RateLimitError(
        'Rate limit exceeded. Try again later.',
        retryAfter: retryAfter.isNegative ? Duration.zero : retryAfter,
      );
    }

    timestamps.addLast(now);
  }

  /// Drops all tracked rate-limit buckets.
  void clear() => _buckets.clear();
}
