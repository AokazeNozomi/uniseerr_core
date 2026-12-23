import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:path/path.dart' as path;
import 'package:test/test.dart';
import 'package:uniseerr_foundation/src/errors/domain_errors.dart';
import 'package:uniseerr_foundation/src/indexers/prowlarr_client.dart';
import 'package:uniseerr_foundation/src/indexers/qbittorrent_client.dart';
import 'package:uniseerr_foundation/src/indexers/remote_path_mapper.dart';
import 'package:uniseerr_foundation/src/indexers/sabnzbd_client.dart';

void main() {
  group('ProwlarrClient', () {
    test(
      'sends repeated categories query parameters and sorts Usenet first',
      () async {
        Uri? capturedUri;
        final mockClient = MockClient((request) async {
          expect(request.headers['x-api-key'], 'prowlarr-key');
          if (request.method == 'GET' && request.url.path == '/api/v1/search') {
            capturedUri = request.url;
            return http.Response(
              jsonEncode(<Object>[
                <String, Object?>{
                  'guid': 'torrent-1',
                  'indexerId': 2,
                  'indexer': 'Tracker',
                  'title': 'Torrent Release',
                  'size': 1000,
                  'protocol': 'torrent',
                  'seeders': 50,
                },
                <String, Object?>{
                  'guid': 'usenet-1',
                  'indexerId': 1,
                  'indexer': 'UsenetIdx',
                  'title': 'Usenet Release',
                  'size': 500,
                  'protocol': 'usenet',
                },
              ]),
              200,
            );
          }
          if (request.method == 'POST' &&
              request.url.path == '/api/v1/search') {
            return http.Response('{}', 200);
          }
          if (request.url.path == '/api/v1/system/status') {
            return http.Response('{"version":"1.0"}', 200);
          }
          return http.Response('not found', 404);
        });

        final client = ProwlarrClient(
          baseUrl: 'http://prowlarr.local:9696',
          apiKey: 'prowlarr-key',
          httpClient: mockClient,
        );
        addTearDown(client.close);

        expect(await client.testConnection(), isTrue);

        final results = await client.search(
          query: 'RJ010000',
          categories: <int>[7030, 6000],
          indexerIds: <int>[1, 2],
        );
        expect(capturedUri, isNotNull);
        expect(capturedUri!.query, contains('categories=7030&categories=6000'));
        expect(capturedUri!.query, contains('indexerIds=1&indexerIds=2'));
        expect(results.first.protocol, 'usenet');
        expect(results.last.protocol, 'torrent');

        await client.grabRelease(guid: 'usenet-1', indexerId: 1);
      },
    );
  });

  group('SabnzbdClient', () {
    test('handles version, addUrl, queue, and history', () async {
      final mockClient = MockClient((request) async {
        final mode = request.url.queryParameters['mode'];
        expect(request.url.queryParameters['apikey'], 'sab-secret');
        if (mode == 'version') {
          return http.Response('{"version":"4.3.0"}', 200);
        }
        if (mode == 'addurl') {
          return http.Response(
            '{"status":true,"nzo_ids":["SABnzbd_nzo_1"]}',
            200,
          );
        }
        if (mode == 'queue') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'queue': <String, Object?>{
                'slots': <Object>[
                  <String, Object?>{
                    'nzo_id': 'nzo-1',
                    'filename': 'Work 1',
                    'status': 'Downloading',
                    'cat': 'inkarr',
                    'percentage': '42',
                  },
                ],
              },
            }),
            200,
          );
        }
        if (mode == 'history') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'history': <String, Object?>{
                'slots': <Object>[
                  <String, Object?>{
                    'nzo_id': 'nzo-2',
                    'name': 'Work 2',
                    'status': 'Completed',
                    'category': 'inkarr',
                    'storage': '/downloads/work2',
                  },
                ],
              },
            }),
            200,
          );
        }
        return http.Response('bad', 500);
      });

      final client = SabnzbdClient(
        baseUrl: 'http://sab.local:8080',
        apiKey: 'sab-secret',
        httpClient: mockClient,
      );
      addTearDown(client.close);

      expect(await client.testConnection(), isTrue);
      expect(
        await client.addUrl(
          nzbUrl: 'https://example.invalid/item.nzb',
          category: 'inkarr',
        ),
        'SABnzbd_nzo_1',
      );
      final queue = await client.getQueue(category: 'inkarr');
      expect(queue.single.progressPercent, 42);
      final history = await client.getHistory(category: 'inkarr');
      expect(history.single.storagePath, '/downloads/work2');
      expect(history.single.progressPercent, 100);
    });
  });

  group('QbittorrentClient', () {
    test(
      'logs in, sends SID cookie, retries once on 403, and lists torrents',
      () async {
        var loginCount = 0;
        var infoAttempts = 0;
        final mockClient = MockClient((request) async {
          if (request.url.path == '/api/v2/auth/login') {
            loginCount += 1;
            return http.Response(
              'Ok.',
              200,
              headers: <String, String>{
                'set-cookie': 'SID=session-token-$loginCount; HttpOnly; Path=/',
              },
            );
          }
          if (request.url.path == '/api/v2/app/version') {
            expect(request.headers['cookie'], 'SID=session-token-$loginCount');
            return http.Response('v4.6.0', 200);
          }
          if (request.url.path == '/api/v2/torrents/add') {
            return http.Response('Ok.', 200);
          }
          if (request.url.path == '/api/v2/torrents/info') {
            infoAttempts += 1;
            if (infoAttempts == 1) {
              return http.Response('Forbidden', 403);
            }
            expect(request.headers['cookie'], 'SID=session-token-2');
            return http.Response(
              jsonEncode(<Object>[
                <String, Object?>{
                  'hash': 'abc123',
                  'name': 'Sample Torrent',
                  'state': 'uploading',
                  'category': 'phonarr',
                  'progress': 0.75,
                  'content_path': '/downloads/sample',
                  'save_path': '/downloads',
                },
              ]),
              200,
            );
          }
          return http.Response('not found', 404);
        });

        final client = QbittorrentClient(
          baseUrl: 'http://qbt.local:8080',
          username: 'admin',
          password: 'super-secret-password',
          httpClient: mockClient,
        );
        addTearDown(client.close);

        expect(await client.testConnection(), isTrue);
        await client.addTorrentUrl(
          url: 'magnet:?xt=urn:btih:abc123',
          category: 'phonarr',
        );
        final torrents = await client.listTorrents(category: 'phonarr');
        expect(loginCount, 2);
        expect(torrents.single.progressPercent, 75);
        expect(torrents.single.contentPath, '/downloads/sample');
      },
    );
  });

  group('RemotePathMapper', () {
    late Directory tempDirectory;

    setUp(() {
      tempDirectory = Directory.systemTemp.createTempSync('uniseerr_mapper_');
    });

    tearDown(() {
      if (tempDirectory.existsSync()) {
        tempDirectory.deleteSync(recursive: true);
      }
    });

    test('maps remote prefixes cleanly and blocks traversal escapes', () {
      final allowedRoot = Directory(path.join(tempDirectory.path, 'media'))
        ..createSync(recursive: true);
      final mappedDir = Directory(path.join(allowedRoot.path, 'downloads'))
        ..createSync(recursive: true);

      final mapper = RemotePathMapper(
        allowedLocalRoot: allowedRoot,
        mappings: <RemotePathMapping>[
          RemotePathMapping(
            host: 'qbt.local',
            remotePrefix: '/data/torrents',
            localPrefix: mappedDir.path,
          ),
        ],
      );

      final resolved = mapper.mapPath(
        host: 'QBT.LOCAL',
        remotePath: r'\data\torrents\book\vol1.cbz',
      );
      expect(
        resolved.toLowerCase(),
        path
            .join(
              allowedRoot.resolveSymbolicLinksSync(),
              'downloads',
              'book',
              'vol1.cbz',
            )
            .toLowerCase(),
      );

      expect(
        () => mapper.mapPath(
          host: 'qbt.local',
          remotePath: '/data/torrents/../../etc/passwd',
        ),
        throwsA(isA<ForbiddenError>()),
      );

      expect(
        () => mapper.mapPath(
          host: 'qbt.local',
          remotePath: '/data/torrents2/file.cbz',
        ),
        throwsA(isA<ForbiddenError>()),
      );

      expect(
        () => mapper.mapPath(
          host: 'unknown.local',
          remotePath: '/data/torrents/file.cbz',
        ),
        throwsA(isA<ForbiddenError>()),
      );
    });
  });

  group('ServiceHttpClient baseUrl validation', () {
    test('rejects control chars, whitespace, backslashes, and userinfo', () {
      for (final badBaseUrl in <String>[
        'http://user:pass@service.local:8080',
        'http://@service.local:8080',
        'http://service.local:8080\r\nX-Injected: 1',
        'http://service.local:8080\\evil',
        'http://service.local:8080 with-space',
        'ftp://service.local:21',
        'http://service.local:99999',
      ]) {
        expect(
          () => ProwlarrClient(baseUrl: badBaseUrl, apiKey: 'key'),
          throwsArgumentError,
          reason: 'ProwlarrClient should reject $badBaseUrl',
        );
        expect(
          () => SabnzbdClient(baseUrl: badBaseUrl, apiKey: 'key'),
          throwsArgumentError,
          reason: 'SabnzbdClient should reject $badBaseUrl',
        );
        expect(
          () => QbittorrentClient(
            baseUrl: badBaseUrl,
            username: 'u',
            password: 'p',
          ),
          throwsArgumentError,
          reason: 'QbittorrentClient should reject $badBaseUrl',
        );
      }
    });
  });
}
