/// Internal JSON field readers shared across Fulfillment Protocol v1 and
/// Runner RPC v1 models and clients.
final class JsonReaders {
  JsonReaders._();

  static String requireString(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value is String) {
      return value;
    }
    throw FormatException('Expected string for "$key".');
  }

  static String? optionalString(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value == null) {
      return null;
    }
    if (value is String) {
      return value;
    }
    throw FormatException('Expected string or null for "$key".');
  }

  static bool requireBool(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value is bool) {
      return value;
    }
    throw FormatException('Expected bool for "$key".');
  }

  static bool? optionalBool(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value == null) {
      return null;
    }
    if (value is bool) {
      return value;
    }
    throw FormatException('Expected bool or null for "$key".');
  }

  static int requireInt(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value is int) {
      return value;
    }
    throw FormatException('Expected int for "$key".');
  }

  static int? optionalInt(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value == null) {
      return null;
    }
    if (value is int) {
      return value;
    }
    throw FormatException('Expected int or null for "$key".');
  }

  static double requireDouble(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value is num) {
      return value.toDouble();
    }
    throw FormatException('Expected number for "$key".');
  }

  static List<String> stringList(Object? raw) {
    if (raw == null) {
      return const <String>[];
    }
    if (raw is! List) {
      throw const FormatException('Expected list of strings.');
    }
    return raw
        .map((item) {
          if (item is String) {
            return item;
          }
          throw const FormatException('Expected string list element.');
        })
        .toList(growable: false);
  }

  static List<Map<String, Object?>> objectList(Object? raw) {
    if (raw == null) {
      return const <Map<String, Object?>>[];
    }
    if (raw is! List) {
      throw const FormatException('Expected list of objects.');
    }
    return raw.map(requireObjectMap).toList(growable: false);
  }

  static Map<String, Object?> objectMap(Object? raw) {
    if (raw == null) {
      return const <String, Object?>{};
    }
    return requireObjectMap(raw);
  }

  static Map<String, Object?> requireObjectMap(Object? raw) {
    if (raw is Map<String, Object?>) {
      return raw;
    }
    if (raw is Map) {
      return Map<String, Object?>.from(raw);
    }
    throw const FormatException('Expected JSON object.');
  }

  static Map<String, String> stringMap(Object? raw) {
    if (raw == null) {
      return const <String, String>{};
    }
    if (raw is! Map) {
      throw const FormatException('Expected string-to-string map.');
    }
    final result = <String, String>{};
    for (final entry in raw.entries) {
      final key = entry.key;
      final value = entry.value;
      if (key is! String || value is! String) {
        throw const FormatException('Expected string key and value.');
      }
      result[key] = value;
    }
    return result;
  }
}
