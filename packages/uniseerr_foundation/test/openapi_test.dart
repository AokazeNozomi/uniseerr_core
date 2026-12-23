import 'package:test/test.dart';
import 'package:uniseerr_foundation/src/openapi/route_coverage.dart';

void main() {
  group('verifyOpenApiRouteCoverage', () {
    const validYamlSpec = '''
openapi: 3.1.0
info:
  title: Sample Service
  version: 0.1.0
tags:
  - name: System
  - name: Catalog
paths:
  /healthz:
    get:
      summary: Health probe
  /api/v1/system/status:
    get:
      tags: [System]
  /api/v1/catalog/{providerId}/{externalId}:
    get:
      tags: [Catalog]
''';

    test('passes when registered Shelf routes and OpenAPI spec are synced', () {
      final report = verifyOpenApiRouteCoverage(
        openApiYamlOrJson: validYamlSpec,
        registeredRoutes: const <RegisteredRoute>[
          RegisteredRoute(method: 'GET', path: '/healthz'),
          RegisteredRoute(method: 'GET', path: '/api/v1/system/status'),
          RegisteredRoute(
            method: 'GET',
            path: '/api/v1/catalog/<providerId>/<externalId>',
          ),
        ],
      );

      expect(report.isValid, isTrue);
      expect(report.missingInSpec, isEmpty);
      expect(report.extraInSpec, isEmpty);
      expect(report.untaggedOperations, isEmpty);
    });

    test(
      'detects missing routes, extra routes, and untagged/undeclared tags',
      () {
        const driftedJsonSpec = '''
{
  "openapi": "3.1.0",
  "info": {"title": "Drifted", "version": "0.1.0"},
  "tags": [{"name": "System"}],
  "paths": {
    "/api/v1/system/status": {
      "get": {"tags": ["System"]}
    },
    "/api/v1/orphan": {
      "post": {"tags": ["Undeclared"]}
    },
    "/api/v1/untagged": {
      "delete": {}
    }
  }
}
''';
        final report = verifyOpenApiRouteCoverage(
          openApiYamlOrJson: driftedJsonSpec,
          registeredRoutes: const <RegisteredRoute>[
            RegisteredRoute(method: 'GET', path: '/api/v1/system/status'),
            RegisteredRoute(method: 'GET', path: '/api/v1/missing/<id>'),
          ],
        );

        expect(report.isValid, isFalse);
        expect(report.missingInSpec, <String>['GET /api/v1/missing/{id}']);
        expect(report.extraInSpec, <String>[
          'DELETE /api/v1/untagged',
          'POST /api/v1/orphan',
        ]);
        expect(report.untaggedOperations, <String>[
          'DELETE /api/v1/untagged',
          'POST /api/v1/orphan',
        ]);
      },
    );
  });
}
