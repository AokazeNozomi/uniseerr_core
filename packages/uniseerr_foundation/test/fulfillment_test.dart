import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';
import 'package:uniseerr_foundation/src/errors/domain_errors.dart';
import 'package:uniseerr_foundation/src/fulfillment/fulfillment_client.dart';
import 'package:uniseerr_foundation/src/fulfillment/fulfillment_models.dart';
import 'package:uniseerr_foundation/src/fulfillment/runner_rpc_models.dart';

void main() {
  group('FulfillmentModels round-trip', () {
    test('serializes and deserializes core protocol DTOs', () {
      const status = FulfillmentSystemStatus(
        appName: 'Inkarr',
        version: '0.1.0',
        mediaType: 'manga',
        capabilities: <String>['browse', 'releases'],
        providers: <FulfillmentProviderInfo>[
          FulfillmentProviderInfo(
            id: 'dlsite',
            name: 'DLsite',
            enabled: true,
            ecosystem: 'jp',
          ),
        ],
      );
      final parsedStatus = FulfillmentSystemStatus.fromJson(status.toJson());
      expect(parsedStatus.appName, 'Inkarr');
      expect(parsedStatus.providers.single.ecosystem, 'jp');

      const detail = FulfillmentCatalogDetail(
        providerId: 'dlsite',
        externalId: 'RJ010000',
        canonicalUrl: 'https://example.invalid/work/RJ010000',
        title: 'Sample Work',
        creators: <String>['Circle A'],
        tags: <String>['audio'],
        contentRating: 'adult',
        description: 'Detailed summary',
        previewRefs: <String>['preview-1'],
        audioPreviewRef: 'audio-1',
        unitCount: 5,
        releaseDate: '2026-01-01',
      );
      final parsedDetail = FulfillmentCatalogDetail.fromJson(detail.toJson());
      expect(parsedDetail.description, 'Detailed summary');
      expect(parsedDetail.toSummary().externalId, 'RJ010000');

      const payload = FulfillmentRequestPayload(
        externalId: 'RJ010000',
        providerId: 'dlsite',
        title: 'Sample Work',
        requestedBy: 'alice',
        requestedByUserId: 7,
        uniseerrRequestId: 42,
        releaseOverride: FulfillmentReleaseOverride(guid: 'g1', indexerId: 3),
        options: <String, Object?>{'preferUsenet': true},
      );
      final parsedPayload = FulfillmentRequestPayload.fromJson(
        payload.toJson(),
      );
      expect(parsedPayload.releaseOverride?.guid, 'g1');
      expect(parsedPayload.uniseerrRequestId, 42);

      const libraryItem = FulfillmentLibraryItem(
        externalId: 'lib-1',
        providerId: 'dlsite',
        canonicalIds: <String, String>{'dlsite': 'RJ010000'},
        title: 'Sample Work',
        isAdult: true,
        capabilitiesState: <String, Object?>{'subtitles': 'ready'},
        updatedAt: '2026-01-02T00:00:00Z',
      );
      expect(
        FulfillmentLibraryItem.fromJson(libraryItem.toJson()).canonicalIds,
        <String, String>{'dlsite': 'RJ010000'},
      );

      const webhook = FulfillmentWebhookEvent(
        instanceId: 'inkarr-1',
        remoteRequestId: 'req-9',
        uniseerrRequestId: 42,
        status: 'completed',
        progressPercent: 100,
        stage: 'promoted',
        libraryExternalId: 'lib-1',
        isAdult: true,
      );
      expect(
        FulfillmentWebhookEvent.fromJson(webhook.toJson()).progressPercent,
        100,
      );
    });
  });

  group('RunnerRpcModels round-trip', () {
    test('serializes stage artifact, fetch media, and sealed DownloadPlan', () {
      const stageReq = StageArtifactRequest(
        ecosystem: 'dlsite',
        artifactId: 'art-1',
        expectedSha256: 'deadbeef',
        base64Bytes: 'AQID',
      );
      expect(
        StageArtifactRequest.fromJson(stageReq.toJson()).expectedSha256,
        'deadbeef',
      );

      const fetchReq = RunnerFetchMediaRequest(
        url: 'https://example.invalid/cover.png',
        headers: <String, String>{'referer': 'https://example.invalid'},
        allowedHosts: <String>['example.invalid'],
        maxBytes: 1024,
        jpProxyPolicy: JpProxyPolicy.fallback403451,
        requireRasterImage: true,
      );
      final parsedFetch = RunnerFetchMediaRequest.fromJson(fetchReq.toJson());
      expect(parsedFetch.jpProxyPolicy, JpProxyPolicy.fallback403451);
      expect(parsedFetch.requireRasterImage, isTrue);

      const DownloadPlan archivePlan = ArchiveDownloadPlan(
        volumes: <DownloadVolume>[
          DownloadVolume(
            url: 'https://example.invalid/vol1.zip',
            filename: 'vol1.zip',
            sizeBytes: 2048,
          ),
        ],
      );
      final parsedArchive = DownloadPlan.fromJson(archivePlan.toJson());
      expect(parsedArchive, isA<ArchiveDownloadPlan>());
      expect(
        (parsedArchive as ArchiveDownloadPlan).volumes.single.sizeBytes,
        2048,
      );

      const DownloadPlan treePlan = FileTreeDownloadPlan(
        files: <DownloadTreeFile>[
          DownloadTreeFile(
            relativePath: 'track01.flac',
            url: 'https://example.invalid/track01.flac',
          ),
        ],
      );
      final parsedTree = DownloadPlan.fromJson(treePlan.toJson());
      expect(parsedTree, isA<FileTreeDownloadPlan>());
      expect(
        (parsedTree as FileTreeDownloadPlan).files.single.relativePath,
        'track01.flac',
      );
    });
  });

  group('FulfillmentClient', () {
    test('sends X-Api-Key and maps endpoints cleanly', () async {
      final seenRequests = <http.Request>[];
      final mockClient = MockClient((request) async {
        seenRequests.add(request);
        expect(request.headers['x-api-key'], 'secret-api-key');

        final path = request.url.path;
        if (path == '/api/v1/system/status') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'appName': 'Phonarr',
              'version': '1.0.0',
              'mediaType': 'asmr',
              'capabilities': <String>['audio'],
              'providers': <Object>[],
            }),
            200,
          );
        }
        if (path == '/api/v1/catalog/cover') {
          return http.Response.bytes(
            Uint8List.fromList(<int>[1, 2, 3, 4]),
            200,
          );
        }
        if (path == '/api/v1/requests' && request.method == 'POST') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'remoteRequestId': 'job-1',
              'status': 'queued',
              'progressPercent': 0,
              'stage': 'accepted',
            }),
            201,
          );
        }
        if (path == '/api/v1/requests/status') {
          expect(request.url.queryParametersAll['ids'], <String>[
            'job-1',
            'job-2',
          ]);
          return http.Response(
            jsonEncode(<Object>[
              <String, Object?>{
                'remoteRequestId': 'job-1',
                'status': 'running',
                'progressPercent': 45.5,
                'stage': 'downloading',
              },
            ]),
            200,
          );
        }
        if (path == '/api/v1/library/lib-1/actions') {
          return http.Response(
            jsonEncode(<String, Object?>{'ok': true, 'message': 'done'}),
            200,
          );
        }
        if (path == '/api/v1/users/7/dlsite-session') {
          return http.Response('', 204);
        }
        return http.Response('secret-api-key leaked', 401);
      });

      final client = FulfillmentClient(
        baseUrl: 'http://inkarr.local:8080',
        apiKey: 'secret-api-key',
        httpClient: mockClient,
      );
      addTearDown(client.close);

      final status = await client.getSystemStatus();
      expect(status.appName, 'Phonarr');

      final cover = await client.fetchCoverBytes('cov-123');
      expect(cover, Uint8List.fromList(<int>[1, 2, 3, 4]));

      final created = await client.createRequest(
        const FulfillmentRequestPayload(
          externalId: 'RJ1',
          title: 'Work',
          requestedBy: 'alice',
        ),
      );
      expect(created.remoteRequestId, 'job-1');

      final statuses = await client.getRequestsStatus(<String>[
        'job-1',
        'job-2',
      ]);
      expect(statuses.single.progressPercent, 45.5);

      final actionResult = await client.runLibraryAction(
        'lib-1',
        'rescan',
        const <String, Object?>{'force': true},
      );
      expect(actionResult.ok, isTrue);

      await client.syncUserDlsiteSession(
        userId: 7,
        sessionPayload: const <String, Object?>{'cookie': 'abc'},
      );
      await client.clearUserDlsiteSession(userId: 7);

      // Verify secret redaction in HTTP error mapping.
      try {
        await client.getLibraryItem('missing');
        fail('Expected UnauthorizedError');
      } on UnauthorizedError catch (error) {
        expect(error.message, isNot(contains('secret-api-key')));
        expect(error.message, contains('[REDACTED]'));
      }
    });

    test(
      'encodes canonical IDs once in path segments without double-encoding',
      () async {
        final seenPaths = <String>[];
        final mockClient = MockClient((request) async {
          seenPaths.add(request.url.path);
          if (request.url.pathSegments.contains('catalog')) {
            return http.Response(
              jsonEncode(<String, Object?>{
                'providerId': 'dlsite',
                'externalId': 'dlsite:RJ010000',
                'canonicalUrl': 'https://example.invalid/work/RJ010000',
                'title': 'Sample Work',
                'creators': <String>[],
                'tags': <String>[],
                'contentRating': 'adult',
                'description': 'Summary',
                'previewRefs': <String>[],
              }),
              200,
            );
          }
          if (request.url.pathSegments.last == 'cancel') {
            return http.Response(
              jsonEncode(<String, Object?>{
                'remoteRequestId': 'req:42',
                'status': 'cancelled',
                'progressPercent': 0,
                'stage': 'cancelled',
              }),
              200,
            );
          }
          if (request.url.pathSegments.last == 'actions') {
            return http.Response(
              jsonEncode(<String, Object?>{'ok': true, 'message': 'done'}),
              200,
            );
          }
          return http.Response(
            jsonEncode(<String, Object?>{
              'externalId': 'dlsite:RJ010000',
              'providerId': 'dlsite',
              'canonicalIds': <String, String>{'dlsite': 'RJ010000'},
              'title': 'Sample Work',
              'isAdult': true,
              'capabilitiesState': <String, Object?>{},
              'updatedAt': '2026-01-02T00:00:00Z',
            }),
            200,
          );
        });

        final client = FulfillmentClient(
          baseUrl: 'http://inkarr.local:8080/sub/',
          apiKey: 'secret-api-key',
          httpClient: mockClient,
        );
        addTearDown(client.close);

        await client.getCatalogItem('dlsite', 'dlsite:RJ010000');
        await client.getCatalogItem('source/1', 'item%20with spaces');
        await client.cancelRequest('req:42');
        await client.getLibraryItem('dlsite:RJ010000');
        await client.runLibraryAction(
          'dlsite:RJ010000',
          'rescan',
          const <String, Object?>{},
        );

        expect(seenPaths, <String>[
          '/sub/api/v1/catalog/dlsite/dlsite%3ARJ010000',
          '/sub/api/v1/catalog/source%2F1/item%2520with%20spaces',
          '/sub/api/v1/requests/req%3A42/cancel',
          '/sub/api/v1/library/dlsite%3ARJ010000',
          '/sub/api/v1/library/dlsite%3ARJ010000/actions',
        ]);

        for (final invalidSegment in <String>['', '.', '..', 'bad\nid']) {
          await expectLater(
            client.getCatalogItem(invalidSegment, 'ok'),
            throwsA(isA<ValidationError>()),
          );
          await expectLater(
            client.cancelRequest(invalidSegment),
            throwsA(isA<ValidationError>()),
          );
        }
        for (final seenPath in seenPaths) {
          expect(seenPath, isNot(contains('%253A')));
        }
      },
    );

    test('rejects unsafe baseUrl values with userinfo or control chars', () {
      for (final badBaseUrl in <String>[
        'http://user:pass@inkarr.local:8080',
        'http://@inkarr.local:8080',
        'http://inkarr.local:8080\n',
        'http://inkarr.local\\evil',
      ]) {
        expect(
          () => FulfillmentClient(baseUrl: badBaseUrl, apiKey: 'k'),
          throwsArgumentError,
        );
      }
    });
  });
}
