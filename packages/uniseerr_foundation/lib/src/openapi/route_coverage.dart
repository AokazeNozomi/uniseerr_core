import 'dart:convert';

import 'package:meta/meta.dart';
import 'package:yaml/yaml.dart';

/// A registered HTTP route expressed in either OpenAPI `{param}` or Shelf
/// `<param>` path syntax.
@immutable
final class RegisteredRoute {
  const RegisteredRoute({required this.method, required this.path});

  final String method;
  final String path;
}

/// Comparison result returned by [verifyOpenApiRouteCoverage].
@immutable
final class OpenApiCoverageReport {
  const OpenApiCoverageReport({
    required this.missingInSpec,
    required this.extraInSpec,
    required this.untaggedOperations,
  });

  final List<String> missingInSpec;
  final List<String> extraInSpec;
  final List<String> untaggedOperations;

  bool get isValid =>
      missingInSpec.isEmpty &&
      extraInSpec.isEmpty &&
      untaggedOperations.isEmpty;
}

const Set<String> _httpMethods = <String>{
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'head',
  'options',
};

final RegExp _shelfParameterPattern = RegExp(r'<([^>|]+)(?:\|[^>]+)?>');

/// Verifies route and tag parity between an OpenAPI YAML/JSON specification and
/// a list of registered Shelf routes.
OpenApiCoverageReport verifyOpenApiRouteCoverage({
  required String openApiYamlOrJson,
  required List<RegisteredRoute> registeredRoutes,
  Set<String> ignoredPaths = const <String>{'/healthz'},
}) {
  final document = _parseOpenApiDocument(openApiYamlOrJson);
  final normalizedIgnored = ignoredPaths.map(_normalizeRoutePath).toSet();

  final declaredTags = _extractDeclaredTags(document);
  final specOperations = <String>{};
  final untaggedOperations = <String>[];

  final rawPaths = document['paths'];
  if (rawPaths is Map) {
    for (final pathEntry in rawPaths.entries) {
      final rawPath = pathEntry.key;
      final pathItem = pathEntry.value;
      if (rawPath is! String || pathItem is! Map) {
        continue;
      }
      final normalizedPath = _normalizeRoutePath(rawPath);
      if (normalizedIgnored.contains(normalizedPath)) {
        continue;
      }

      for (final operationEntry in pathItem.entries) {
        final rawMethod = operationEntry.key;
        final operation = operationEntry.value;
        if (rawMethod is! String || operation is! Map) {
          continue;
        }
        final method = rawMethod.trim().toLowerCase();
        if (!_httpMethods.contains(method)) {
          continue;
        }
        final key = '${method.toUpperCase()} $normalizedPath';
        specOperations.add(key);

        final rawTags = operation['tags'];
        final tags = rawTags is List
            ? rawTags.whereType<String>().toList(growable: false)
            : const <String>[];
        if (tags.isEmpty || tags.any((tag) => !declaredTags.contains(tag))) {
          untaggedOperations.add(key);
        }
      }
    }
  }

  final registeredOperations = <String>{};
  for (final route in registeredRoutes) {
    final normalizedPath = _normalizeRoutePath(route.path);
    if (normalizedIgnored.contains(normalizedPath)) {
      continue;
    }
    final method = route.method.trim().toUpperCase();
    registeredOperations.add('$method $normalizedPath');
  }

  final missingInSpec = registeredOperations.difference(specOperations).toList()
    ..sort();
  final extraInSpec = specOperations.difference(registeredOperations).toList()
    ..sort();
  untaggedOperations.sort();

  return OpenApiCoverageReport(
    missingInSpec: missingInSpec,
    extraInSpec: extraInSpec,
    untaggedOperations: untaggedOperations,
  );
}

Map<Object?, Object?> _parseOpenApiDocument(String rawSpec) {
  final trimmed = rawSpec.trim();
  if (trimmed.isEmpty) {
    throw const FormatException('OpenAPI document is empty.');
  }
  final Object? parsed;
  if (trimmed.startsWith('{')) {
    parsed = jsonDecode(trimmed);
  } else {
    parsed = _convertYamlValue(loadYaml(trimmed));
  }
  if (parsed is! Map) {
    throw const FormatException('OpenAPI document root must be an object.');
  }
  return Map<Object?, Object?>.from(parsed);
}

Object? _convertYamlValue(Object? value) {
  if (value is YamlMap) {
    final result = <Object?, Object?>{};
    for (final entry in value.entries) {
      result[entry.key] = _convertYamlValue(entry.value);
    }
    return result;
  }
  if (value is YamlList) {
    return value.map<Object?>(_convertYamlValue).toList(growable: false);
  }
  return value;
}

Set<String> _extractDeclaredTags(Map<Object?, Object?> document) {
  final rawTags = document['tags'];
  if (rawTags is! List) {
    return const <String>{};
  }
  final declared = <String>{};
  for (final item in rawTags) {
    if (item is Map && item['name'] is String) {
      declared.add(item['name'] as String);
    }
  }
  return declared;
}

String _normalizeRoutePath(String rawPath) {
  var normalized = rawPath.trim();
  if (!normalized.startsWith('/')) {
    normalized = '/$normalized';
  }
  normalized = normalized.replaceAllMapped(
    _shelfParameterPattern,
    (match) => '{${match.group(1)}}',
  );
  while (normalized.length > 1 && normalized.endsWith('/')) {
    normalized = normalized.substring(0, normalized.length - 1);
  }
  return normalized;
}
