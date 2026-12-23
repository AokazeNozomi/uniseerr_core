import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:path/path.dart' as path_package;
import 'package:test/test.dart';
import 'package:uniseerr_dlsite/uniseerr_dlsite.dart';
import 'package:uniseerr_foundation/uniseerr_foundation.dart';

void main() {
  final fixedNow = DateTime.utc(2026, 6, 1, 12);
  final futureExpiry = fixedNow.add(const Duration(days: 30));
  final pastExpiry = fixedNow.subtract(const Duration(days: 1));

  DLsiteCookie validSessionCookie({
    String name = '__DLsite_SID',
    String value = 'secret-session-token-12345',
    String domain = '.dlsite.com',
  }) => DLsiteCookie(
    name: name,
    value: value,
    domain: domain,
    expiresAt: futureExpiry,
    secure: true,
    httpOnly: true,
  );

  group('classifyWorkType and work code validation', () {
    test('maps verified DLsite work types and defaults games to other', () {
      expect(classifyWorkType('SOU'), DLsiteMediaCategory.asmr);
      expect(classifyWorkType('sou'), DLsiteMediaCategory.asmr);
      expect(classifyWorkType('MNG'), DLsiteMediaCategory.doujinshi);
      expect(classifyWorkType('CG'), DLsiteMediaCategory.doujinshi);
      expect(classifyWorkType('ICG'), DLsiteMediaCategory.doujinshi);
      expect(classifyWorkType('DOH'), DLsiteMediaCategory.doujinshi);
      expect(classifyWorkType('MOV'), DLsiteMediaCategory.hova);
      expect(classifyWorkType('ANI'), DLsiteMediaCategory.hova);
      expect(classifyWorkType('RPG'), DLsiteMediaCategory.other);
      expect(classifyWorkType('ADV'), DLsiteMediaCategory.other);
      expect(classifyWorkType('SLG'), DLsiteMediaCategory.other);
      expect(classifyWorkType(null), DLsiteMediaCategory.other);
      expect(classifyWorkType(''), DLsiteMediaCategory.other);
    });

    test('normalizes valid RJ/BJ/VJ codes and rejects invalid inputs', () {
      expect(DLsiteClient.normalizeWorkCode('rj01234567'), 'RJ01234567');
      expect(DLsiteClient.normalizeWorkCode(' BJ123456 '), 'BJ123456');
      expect(DLsiteClient.normalizeWorkCode('vj1234567'), 'VJ1234567');

      for (final invalid in <String>[
        '',
        'RJ12345',
        'RJ123456789',
        'XJ012345',
        '../RJ012345',
        'RJ012345/../../etc/passwd',
        'RJ012345 extra',
        'https://www.dlsite.com/maniax/work/=/product_id/RJ012345.html',
      ]) {
        expect(
          () => DLsiteClient.normalizeWorkCode(invalid),
          throwsA(isA<ValidationError>()),
          reason: 'Expected ValidationError for "$invalid"',
        );
      }
    });
  });

  group('cookie parsing, filtering, and atomic store', () {
    test(
      'parses Cookie-Editor JSON array and filters foreign/expired entries',
      () {
        final rawJson = jsonEncode(<Map<String, Object?>>[
          <String, Object?>{
            'name': '__DLsite_SID',
            'value': 'valid-sid-value',
            'domain': '.dlsite.com',
            'path': '/',
            'expirationDate': futureExpiry.millisecondsSinceEpoch / 1000,
            'secure': true,
            'httpOnly': true,
          },
          <String, Object?>{
            'name': 'play_token',
            'value': 'valid-play-token',
            'domain': 'play.dlsite.com',
            'session': true,
            'secure': true,
            'httpOnly': false,
          },
          <String, Object?>{
            'name': 'expired_cookie',
            'value': 'old-value',
            'domain': '.dlsite.com',
            'expirationDate': pastExpiry.millisecondsSinceEpoch / 1000,
          },
          <String, Object?>{
            'name': 'foreign_cookie',
            'value': 'evil-value',
            'domain': 'evil.example.com',
            'session': true,
          },
          <String, Object?>{
            'name': 'suffix_spoof',
            'value': 'spoof-value',
            'domain': 'evildlsite.com',
            'session': true,
          },
          <String, Object?>{
            'name': 'prefix_spoof',
            'value': 'spoof-value-2',
            'domain': 'dlsite.com.evil.com',
            'session': true,
          },
          <String, Object?>{
            'name': 'empty_cookie',
            'value': '   ',
            'domain': '.dlsite.com',
            'session': true,
          },
        ]);

        final parsed = parseCookieHeaderOrNetscapeOrJson(
          rawJson,
          clock: () => fixedNow,
        );

        expect(parsed.map((cookie) => cookie.name), <String>[
          '__DLsite_SID',
          'play_token',
        ]);
        expect(parsed.first.domain, 'dlsite.com');
        expect(parsed.first.httpOnly, isTrue);
        expect(parsed.first.toString(), isNot(contains('valid-sid-value')));
        expect(parsed.first.toString(), contains('[REDACTED]'));
      },
    );

    test('parses Netscape cookies.txt including #HttpOnly_ entries', () {
      final futureSeconds = futureExpiry.millisecondsSinceEpoch ~/ 1000;
      final pastSeconds = pastExpiry.millisecondsSinceEpoch ~/ 1000;
      final netscape = [
        '# Netscape HTTP Cookie File',
        '#HttpOnly_.dlsite.com\tTRUE\t/\tTRUE\t$futureSeconds\t__DLsite_SID\tnetscape-sid',
        'play.dlsite.com\tFALSE\t/\tTRUE\t0\tadultchecked\t1',
        '.dlsite.com\tTRUE\t/\tTRUE\t$pastSeconds\texpired\tstale',
        '.example.com\tTRUE\t/\tTRUE\t$futureSeconds\tother\tleak',
      ].join('\n');

      final parsed = parseCookieHeaderOrNetscapeOrJson(
        netscape,
        clock: () => fixedNow,
      );

      expect(parsed.length, 2);
      expect(parsed[0].name, '__DLsite_SID');
      expect(parsed[0].httpOnly, isTrue);
      expect(parsed[0].value, 'netscape-sid');
      expect(parsed[1].name, 'adultchecked');
      expect(parsed[1].expiresAt, isNull);
    });

    test('parses raw Cookie header string', () {
      final parsed = parseCookieHeaderOrNetscapeOrJson(
        'Cookie: __DLsite_SID=header-token-99; adultchecked=1; empty=',
        clock: () => fixedNow,
      );

      expect(parsed.map((cookie) => cookie.name), <String>[
        '__DLsite_SID',
        'adultchecked',
      ]);
      expect(parsed.every((cookie) => cookie.domain == 'dlsite.com'), isTrue);
    });

    test('atomically persists and reloads filtered cookies', () async {
      final tempDir = Directory.systemTemp.createTempSync('uniseerr_dlsite_');
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final cookieFile = File(path_package.join(tempDir.path, 'cookies.json'));
      final store = DLsiteCookieStore(cookieFile, clock: () => fixedNow);

      await store.save(<DLsiteCookie>[
        validSessionCookie(),
        DLsiteCookie(
          name: 'evil',
          value: 'should-be-dropped',
          domain: 'example.com',
          expiresAt: futureExpiry,
        ),
        DLsiteCookie(
          name: 'stale',
          value: 'should-expire',
          domain: '.dlsite.com',
          expiresAt: pastExpiry,
        ),
      ]);

      expect(cookieFile.existsSync(), isTrue);
      if (!Platform.isWindows) {
        final mode = cookieFile.statSync().mode & 0x1ff;
        expect(mode, 0x180); // 0600
      }

      final loaded = await store.load();
      expect(loaded.length, 1);
      expect(loaded.single.name, '__DLsite_SID');
      expect(loaded.single.value, 'secret-session-token-12345');

      // Overwrite succeeds cleanly and clear removes file.
      await store.save(<DLsiteCookie>[
        validSessionCookie(value: 'rotated-session-token-67890'),
      ]);
      final reloaded = await store.load();
      expect(reloaded.single.value, 'rotated-session-token-67890');

      await store.clear();
      expect(cookieFile.existsSync(), isFalse);
      expect(await store.load(), isEmpty);
    });
  });

  group('fetchPublicMetadata', () {
    test('parses product.json metadata including creators, cover, and SFW fallback', () async {
      final requestedUrls = <Uri>[];
      final mockClient = MockClient((request) async {
        requestedUrls.add(request.url);
        if (request.url.path.contains('/maniax/') &&
            request.url.queryParameters['workno'] == 'RJ01000001') {
          return http.Response(
            jsonEncode(<Map<String, Object?>>[
              <String, Object?>{
                'work_name': 'Midnight Whisper',
                'maker_name': 'Moon Circle',
                'work_type': 'SOU',
                'age_category': 3,
                'age_category_string': 'R18',
                'regist_date': '2026-01-15',
                'intro': 'Relaxing audio drama.',
                'image_main': <String, Object?>{
                  'url': '//img.dlsite.jp/modpub/images2/work/doujin/RJ01000001_img_main.jpg',
                },
                'creaters': <String, Object?>{
                  'voice_by': <Map<String, String>>[
                    <String, String>{'name': 'Actor One'},
                  ],
                  'illust_by': <Map<String, String>>[
                    <String, String>{'name': 'Artist One'},
                  ],
                },
                'genres': <Map<String, String>>[
                  <String, String>{'name': 'Whisper'},
                ],
              },
            ]),
            200,
            headers: const <String, String>{'content-type': 'application/json'},
          );
        }
        if (request.url.path.contains('/maniax/') &&
            request.url.queryParameters['workno'] == 'RJ02000002') {
          return http.Response('[]', 200);
        }
        if (request.url.path.contains('/home/') &&
            request.url.queryParameters['workno'] == 'RJ02000002') {
          return http.Response(
            jsonEncode(<Map<String, Object?>>[
              <String, Object?>{
                'work_name': 'Sunny Guide',
                'work_type': 'MNG',
                'age_category': 1,
                'age_category_string': 'all-ages',
              },
            ]),
            200,
            headers: const <String, String>{'content-type': 'application/json'},
          );
        }
        return http.Response('[]', 200);
      });

      final client = DLsiteClient(
        httpClient: mockClient,
        clock: () => fixedNow,
      );

      final adult = await client.fetchPublicMetadata('rj01000001');
      expect(adult, isNotNull);
      expect(adult!.workCode, 'RJ01000001');
      expect(adult.title, 'Midnight Whisper');
      expect(adult.circle, 'Moon Circle');
      expect(adult.category, DLsiteMediaCategory.asmr);
      expect(adult.isAdult, isTrue);
      expect(adult.voiceActors, <String>['Actor One']);
      expect(adult.illustrators, <String>['Artist One']);
      expect(adult.tags, <String>['Whisper']);
      expect(
        adult.coverUrl,
        'https://img.dlsite.jp/modpub/images2/work/doujin/RJ01000001_img_main.jpg',
      );

      final sfw = await client.fetchPublicMetadata('RJ02000002');
      expect(sfw, isNotNull);
      expect(sfw!.category, DLsiteMediaCategory.doujinshi);
      expect(sfw.isAdult, isFalse);
      expect(
        sfw.productUrl,
        contains('/home/work/=/product_id/RJ02000002.html'),
      );
    });

    test('negative-caches empty and 404 product.json responses', () async {
      var callCount = 0;
      final mockClient = MockClient((request) async {
        callCount += 1;
        return http.Response('[]', 200);
      });

      final client = DLsiteClient(
        httpClient: mockClient,
        clock: () => fixedNow,
      );
      expect(await client.fetchPublicMetadata('RJ09999999'), isNull);
      // Primary /maniax + SFW /home fallback = 2 requests.
      expect(callCount, 2);

      // Second lookup hits negative cache with zero extra requests.
      expect(await client.fetchPublicMetadata('RJ09999999'), isNull);
      expect(callCount, 2);
    });
  });

  group('Play v3 purchased library and testSession', () {
    test('caps synchronous product.json hydration at 24, classifies PC games as other, and supports exact-code on-demand hydration', () async {
      final sales = <Map<String, Object?>>[
        <String, Object?>{'workno': 'RJ00000001', 'sales_date': '2026-01-01'},
        for (var index = 1; index <= 30; index++)
          <String, Object?>{
            'workno': 'RJ1${index.toString().padLeft(6, '0')}',
            'sales_date': '2026-02-01',
          },
      ];
      final productRequests = <String>[];

      final mockClient = MockClient((request) async {
        if (request.url.path == '/api/v3/content/sales') {
          return http.Response(
            jsonEncode(<String, Object?>{'works': sales}),
            200,
            headers: const <String, String>{'content-type': 'application/json'},
          );
        }
        if (request.url.path == '/api/v3/content/works') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'works': <Map<String, Object?>>[
                <String, Object?>{
                  'workno': 'RJ00000001',
                  'name': <String, String>{'en_US': 'Tactical PC Game'},
                  'maker': <String, Object?>{
                    'name': <String, String>{'en_US': 'Studio Game'},
                  },
                  'work_type': 'RPG',
                  'work_files': <String, String>{
                    'main': 'https://img.dlsite.jp/main/RJ00000001.jpg',
                  },
                },
              ],
            }),
            200,
            headers: const <String, String>{'content-type': 'application/json'},
          );
        }
        if (request.url.path.endsWith('/api/=/product.json')) {
          final code = request.url.queryParameters['workno']!;
          productRequests.add(code);
          return http.Response(
            jsonEncode(<Map<String, Object?>>[
              <String, Object?>{
                'work_name': 'Hydrated $code',
                'work_type': code == 'RJ1000028' ? 'SOU' : 'MNG',
              },
            ]),
            200,
            headers: const <String, String>{'content-type': 'application/json'},
          );
        }
        return http.Response('not found', 404);
      });

      final client = DLsiteClient(
        httpClient: mockClient,
        clock: () => fixedNow,
      );
      final cookies = <DLsiteCookie>[validSessionCookie()];

      expect(await client.testSession(cookies: cookies), 31);

      final allWorks = await client.listPurchasedWorks(cookies: cookies);
      expect(allWorks.length, 31);
      // Synchronous product.json fallback strictly capped at 24.
      expect(productRequests.length, 24);
      expect(allWorks.first.workCode, 'RJ00000001');
      expect(allWorks.first.category, DLsiteMediaCategory.other);
      expect(allWorks.first.isPlayCompatible, isTrue);

      // Item #28 was outside the initial 24 synchronous hydrations; querying
      // its exact code hydrates it on demand.
      productRequests.clear();
      final filtered = await client.listPurchasedWorks(
        cookies: cookies,
        query: 'rj1000028',
        category: DLsiteMediaCategory.asmr,
      );
      expect(filtered.length, 1);
      expect(filtered.single.workCode, 'RJ1000028');
      expect(filtered.single.category, DLsiteMediaCategory.asmr);
      expect(filtered.single.title, 'Hydrated RJ1000028');
      expect(productRequests, <String>['RJ1000028']);
    });
  });

  group(
    'download resolution, geo-blocking, ziptree fallback, and cookie isolation',
    () {
      test(
        'resolves multi-volume /download/=/number/N links in sorted order',
        () async {
          final mockClient = MockClient((request) async {
            expect(request.headers['cookie'], contains('__DLsite_SID='));
            const html = '''
<html><body>
  <a href="/maniax/download/=/number/2/product_id/RJ01234567.html">Part 2</a>
  <a href="/maniax/download/=/number/1/product_id/RJ01234567.html">Part 1</a>
</body></html>
''';
            return http.Response(
              html,
              200,
              headers: const <String, String>{'content-type': 'text/html'},
            );
          });

          final client = DLsiteClient(
            httpClient: mockClient,
            clock: () => fixedNow,
          );
          final plan = await client.resolveDownloadPlan(
            workCode: 'RJ01234567',
            cookies: <DLsiteCookie>[validSessionCookie()],
          );

          expect(plan, isA<DLsiteArchiveDownloadPlan>());
          final archivePlan = plan as DLsiteArchiveDownloadPlan;
          expect(archivePlan.volumes.length, 2);
          expect(archivePlan.volumes[0].partNumber, 1);
          expect(archivePlan.volumes[1].partNumber, 2);
        },
      );

      test('detects restricted-access-notice geo-block and falls back to jpProxyClient', () async {
        final directClient = MockClient((request) async {
          return http.Response(
            '<html><div class="restricted-access-notice">Blocked</div></html>',
            200,
            headers: const <String, String>{'content-type': 'text/html'},
          );
        });
        final proxyClient = MockClient((request) async {
          return http.Response(
            '<a href="/maniax/download/=/number/1/product_id/RJ01234567.html">Vol 1</a>',
            200,
            headers: const <String, String>{'content-type': 'text/html'},
          );
        });

        final unproxied = DLsiteClient(
          httpClient: directClient,
          clock: () => fixedNow,
        );
        await expectLater(
          unproxied.resolveDownloadPlan(
            workCode: 'RJ01234567',
            cookies: <DLsiteCookie>[validSessionCookie()],
          ),
          throwsA(
            isA<UpstreamError>().having(
              (error) => error.code,
              'code',
              'geo_restricted',
            ),
          ),
        );

        final proxied = DLsiteClient(
          httpClient: directClient,
          jpProxyClient: proxyClient,
          clock: () => fixedNow,
        );
        final plan = await proxied.resolveDownloadPlan(
          workCode: 'RJ01234567',
          cookies: <DLsiteCookie>[validSessionCookie()],
        );
        expect(plan, isA<DLsiteArchiveDownloadPlan>());
      });

      test(
        'falls back to Play ziptree.json and skips encrypted/ebook entries',
        () async {
          final mockClient = MockClient((request) async {
            if (request.url.path.contains('/download/=/product_id/')) {
              return http.Response('not found', 404);
            }
            if (request.url.host == 'play.dl.dlsite.com' &&
                request.url.path == '/api/v3/download/sign/cookie') {
              return http.Response(
                jsonEncode(<String, Object?>{
                  'url': 'https://play.dl.dlsite.com/content/RJ01234567/',
                  'cookies': <String, String>{
                    'CloudFront-Policy': 'policy-abc',
                    'CloudFront-Signature': 'sig-xyz',
                  },
                }),
                200,
                headers: const <String, String>{
                  'content-type': 'application/json',
                },
              );
            }
            if (request.url.path.endsWith('/ziptree.json')) {
              expect(
                request.headers['cookie'],
                contains('CloudFront-Policy=policy-abc'),
              );
              return http.Response(
                jsonEncode(<String, Object?>{
                  'tree': <Map<String, Object?>>[
                    <String, Object?>{
                      'type': 'folder',
                      'name': 'audio',
                      'children': <Map<String, Object?>>[
                        <String, Object?>{
                          'type': 'file',
                          'name': 'track01.mp3',
                          'hashname': 'hash_track_01.mp3',
                        },
                        <String, Object?>{
                          'type': 'file',
                          'name': 'protected.jpg',
                          'hashname': 'hash_crypt_01.jpg',
                        },
                        <String, Object?>{
                          'type': 'file',
                          'name': 'viewer_book',
                          'hashname': 'hash_ebook_01',
                        },
                      ],
                    },
                  ],
                  'playfile': <String, Object?>{
                    'hash_track_01.mp3': <String, Object?>{
                      'type': 'audio',
                      'hashname': 'hash_track_01.mp3',
                      'length': 4096,
                    },
                    'hash_crypt_01.jpg': <String, Object?>{
                      'type': 'image',
                      'hashname': 'hash_crypt_01.jpg',
                      'length': 1024,
                      'files': <String, Object?>{
                        'optimized': <String, Object?>{'crypt': true},
                      },
                    },
                    'hash_ebook_01': <String, Object?>{
                      'type': 'ebook_fixed',
                      'hashname': 'hash_ebook_01',
                      'length': 2048,
                    },
                  },
                }),
                200,
                headers: const <String, String>{
                  'content-type': 'application/json',
                },
              );
            }
            return http.Response('unexpected', 500);
          });

          final client = DLsiteClient(
            httpClient: mockClient,
            clock: () => fixedNow,
          );
          final plan = await client.resolveDownloadPlan(
            workCode: 'RJ01234567',
            cookies: <DLsiteCookie>[validSessionCookie()],
          );

          expect(plan, isA<DLsiteZipTreeDownloadPlan>());
          final zipPlan = plan as DLsiteZipTreeDownloadPlan;
          expect(zipPlan.files.length, 1);
          expect(zipPlan.files.single.relativePath, 'audio/track01.mp3');
          expect(zipPlan.files.single.sizeBytes, 4096);
        },
      );

      test(
        'rejects non-dlsite.com download links to prevent cookie leaks',
        () async {
          final mockClient = MockClient((request) async {
            const html = '''
<a href="https://evil.example.com/download/RJ01234567.zip">Tampered</a>
''';
            return http.Response(
              html,
              200,
              headers: const <String, String>{'content-type': 'text/html'},
            );
          });

          final client = DLsiteClient(
            httpClient: mockClient,
            clock: () => fixedNow,
          );
          await expectLater(
            client.resolveDownloadPlan(
              workCode: 'RJ01234567',
              cookies: <DLsiteCookie>[validSessionCookie()],
            ),
            throwsA(isA<ForbiddenError>()),
          );

          final tempDir = Directory.systemTemp.createTempSync(
            'uniseerr_dlsite_dl_',
          );
          addTearDown(() => tempDir.deleteSync(recursive: true));
          await expectLater(
            client.downloadFileToPath(
              url: Uri.parse('https://evil.example.com/archive.zip'),
              destination: File(path_package.join(tempDir.path, 'archive.zip')),
              cookies: <DLsiteCookie>[validSessionCookie()],
            ),
            throwsA(isA<ForbiddenError>()),
          );
        },
      );

      test('strips session cookies on CDN redirect while forwarding CloudFront signed Set-Cookie and enforcing maxBytes', () async {
        String? cdnCookieHeader;
        final tempDir = Directory.systemTemp.createTempSync(
          'uniseerr_dlsite_cdn_',
        );
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final mockClient = MockClient((request) async {
          if (request.url.host == 'www.dlsite.com') {
            expect(
              request.headers['cookie'],
              contains('__DLsite_SID=secret-session-token-12345'),
            );
            return http.Response(
              '',
              302,
              headers: const <String, String>{
                'location': 'https://cdn.cloudfront.net/works/RJ01234567.zip',
                'set-cookie':
                    'CloudFront-Policy=signed-pol; Path=/; Secure, '
                    'CloudFront-Signature=signed-sig; Path=/; Secure, '
                    '__DLsite_SID=must-not-leak; Path=/; Secure',
              },
            );
          }
          cdnCookieHeader = request.headers['cookie'];
          return http.Response.bytes(<int>[1, 2, 3, 4, 5, 6, 7, 8], 200);
        });

        final client = DLsiteClient(
          httpClient: mockClient,
          clock: () => fixedNow,
        );
        final target = File(path_package.join(tempDir.path, 'RJ01234567.zip'));
        final written = await client.downloadFileToPath(
          url: Uri.parse(
            'https://www.dlsite.com/maniax/download/=/number/1/product_id/RJ01234567.html',
          ),
          destination: target,
          cookies: <DLsiteCookie>[validSessionCookie()],
          maxBytes: 1024,
        );

        expect(written, 8);
        expect(target.readAsBytesSync().length, 8);
        expect(cdnCookieHeader, isNotNull);
        expect(cdnCookieHeader, contains('CloudFront-Policy=signed-pol'));
        expect(cdnCookieHeader, contains('CloudFront-Signature=signed-sig'));
        expect(cdnCookieHeader, isNot(contains('__DLsite_SID')));
        expect(cdnCookieHeader, isNot(contains('secret-session-token-12345')));
        expect(cdnCookieHeader, isNot(contains('must-not-leak')));
        expect(cdnCookieHeader, isNot(contains('adultchecked')));

        final cappedTarget = File(
          path_package.join(tempDir.path, 'capped.zip'),
        );
        await expectLater(
          client.downloadFileToPath(
            url: Uri.parse(
              'https://www.dlsite.com/maniax/download/=/number/1/product_id/RJ01234567.html',
            ),
            destination: cappedTarget,
            cookies: <DLsiteCookie>[validSessionCookie()],
            maxBytes: 4,
          ),
          throwsA(isA<UpstreamError>()),
        );
        expect(cappedTarget.existsSync(), isFalse);
      });

      test('clears CloudFront signed cookies if an external CDN redirects to a different origin', () async {
        String? secondHostCookieHeader;
        final tempDir = Directory.systemTemp.createTempSync(
          'uniseerr_dlsite_origin_',
        );
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final mockClient = MockClient((request) async {
          if (request.url.host == 'www.dlsite.com') {
            return http.Response(
              '',
              302,
              headers: const <String, String>{
                'location': 'https://cdn.cloudfront.net/step1.zip',
                'set-cookie': 'CloudFront-Policy=signed-pol; Path=/; Secure',
              },
            );
          }
          if (request.url.host == 'cdn.cloudfront.net') {
            expect(
              request.headers['cookie'],
              contains('CloudFront-Policy=signed-pol'),
            );
            return http.Response(
              '',
              302,
              headers: const <String, String>{
                'location': 'https://other.example.com/step2.zip',
              },
            );
          }
          secondHostCookieHeader = request.headers['cookie'];
          return http.Response.bytes(<int>[1, 2, 3], 200);
        });

        final client = DLsiteClient(
          httpClient: mockClient,
          clock: () => fixedNow,
        );
        final target = File(path_package.join(tempDir.path, 'bounce.zip'));
        final written = await client.downloadFileToPath(
          url: Uri.parse(
            'https://www.dlsite.com/maniax/download/=/number/1/product_id/RJ01234567.html',
          ),
          destination: target,
          cookies: <DLsiteCookie>[validSessionCookie()],
        );

        expect(written, 3);
        expect(secondHostCookieHeader, isNull);
      });
    },
  );

  group('model JSON serialization round-trips', () {
    test('round-trips DLsiteDownloadPlan sealed variants', () {
      final archivePlan = DLsiteArchiveDownloadPlan(<DLsiteArchiveVolume>[
        DLsiteArchiveVolume(
          partNumber: 1,
          url: Uri.parse(
            'https://www.dlsite.com/maniax/download/=/number/1/product_id/RJ01234567.html',
          ),
          filename: 'RJ01234567_part1.zip',
        ),
      ]);
      final decodedArchive = DLsiteDownloadPlan.fromJson(archivePlan.toJson());
      expect(decodedArchive, isA<DLsiteArchiveDownloadPlan>());
      expect(
        (decodedArchive as DLsiteArchiveDownloadPlan).volumes.single.partNumber,
        1,
      );

      final zipPlan = DLsiteZipTreeDownloadPlan(
        <DLsiteZipTreeFile>[
          DLsiteZipTreeFile(
            relativePath: 'audio/01.mp3',
            downloadUrl: Uri.parse(
              'https://play.dl.dlsite.com/content/RJ01234567/hash01',
            ),
            sizeBytes: 2048,
          ),
        ],
        signedCookies: <DLsiteCookie>[
          DLsiteCookie(
            name: 'CloudFront-Signature',
            value: 'super-secret-signature-value',
            domain: 'play.dl.dlsite.com',
            expiresAt: futureExpiry,
          ),
        ],
      );
      expect(
        zipPlan.toString(),
        isNot(contains('super-secret-signature-value')),
      );
      expect(zipPlan.toString(), contains('[REDACTED]'));
      final decodedZip = DLsiteDownloadPlan.fromJson(zipPlan.toJson());
      expect(decodedZip, isA<DLsiteZipTreeDownloadPlan>());
      final typedZip = decodedZip as DLsiteZipTreeDownloadPlan;
      expect(typedZip.files.single.relativePath, 'audio/01.mp3');
      expect(typedZip.signedCookies.single.name, 'CloudFront-Signature');
      expect(
        typedZip.signedCookies.single.value,
        'super-secret-signature-value',
      );
    });
  });

  group('round 1 audit regressions', () {
    test(
      'bounds-checks oversized and non-finite cookie timestamps cleanly',
      () async {
        for (final badValue in <Object>[
          9e18,
          -9e18,
          -10,
          8640000000001,
          double.infinity,
          double.nan,
        ]) {
          expect(
            () => DLsiteCookie.fromJson(<String, Object?>{
              'name': '__DLsite_SID',
              'value': 'token-value',
              'domain': 'dlsite.com',
              'expiresAt': badValue,
            }),
            throwsA(isA<FormatException>()),
            reason: 'Expected FormatException for expiresAt=$badValue',
          );
        }

        final jsonExport = jsonEncode(<Map<String, Object?>>[
          <String, Object?>{
            'name': 'too_big_number',
            'value': 'val-1',
            'domain': '.dlsite.com',
            'expirationDate': 9e18,
          },
          <String, Object?>{
            'name': 'too_big_string',
            'value': 'val-2',
            'domain': '.dlsite.com',
            'expirationDate': '1e30',
          },
          <String, Object?>{
            'name': 'negative_number',
            'value': 'val-3',
            'domain': '.dlsite.com',
            'expirationDate': -10,
          },
          <String, Object?>{
            'name': 'valid_cookie',
            'value': 'val-ok',
            'domain': '.dlsite.com',
            'session': true,
          },
        ]);
        final parsedJson = parseCookieHeaderOrNetscapeOrJson(
          jsonExport,
          clock: () => fixedNow,
        );
        expect(parsedJson.map((cookie) => cookie.name), <String>[
          'valid_cookie',
        ]);

        final netscape = [
          '# Netscape HTTP Cookie File',
          '.dlsite.com\tTRUE\t/\tTRUE\t99999999999999999\toversized\tval-1',
          '.dlsite.com\tTRUE\t/\tTRUE\t-5\tnegative\tval-2',
          '.dlsite.com\tTRUE\t/\tTRUE\t0\tvalid_session\tval-ok',
        ].join('\n');
        final parsedNetscape = parseCookieHeaderOrNetscapeOrJson(
          netscape,
          clock: () => fixedNow,
        );
        expect(parsedNetscape.map((cookie) => cookie.name), <String>[
          'valid_session',
        ]);

        final tempDir = Directory.systemTemp.createTempSync(
          'uniseerr_dlsite_ts_',
        );
        addTearDown(() => tempDir.deleteSync(recursive: true));
        final cookieFile = File(
          path_package.join(tempDir.path, 'cookies.json'),
        );
        cookieFile.writeAsStringSync(
          jsonEncode(<String, Object?>{
            'version': 1,
            'cookies': <Map<String, Object?>>[
              <String, Object?>{
                'name': 'corrupt_huge',
                'value': 'bad-val',
                'domain': 'dlsite.com',
                'expiresAt': 9e18,
              },
              <String, Object?>{
                'name': 'corrupt_str',
                'value': 'bad-val-2',
                'domain': 'dlsite.com',
                'expiresAt': 'not-a-timestamp',
              },
              validSessionCookie().toJson(),
            ],
          }),
        );

        final store = DLsiteCookieStore(cookieFile, clock: () => fixedNow);
        expect(store.loadSync().map((cookie) => cookie.name), <String>[
          '__DLsite_SID',
        ]);
        expect((await store.load()).map((cookie) => cookie.name), <String>[
          '__DLsite_SID',
        ]);
      },
    );

    test('fetchPublicMetadata disables automatic redirects and routes geo-redirects via jpProxyClient', () async {
      final followFlags = <bool>[];
      final directClient = MockClient((request) async {
        followFlags.add(request.followRedirects);
        if (request.url.queryParameters['workno'] == 'RJ01000010') {
          return http.Response(
            '',
            302,
            headers: const <String, String>{
              'location':
                  'https://www.dlsite.com/maniax/restricted-access-notice',
            },
          );
        }
        return http.Response(
          '',
          302,
          headers: const <String, String>{
            'location': 'https://evil.example.com/product.json',
          },
        );
      });
      final proxyClient = MockClient((request) async {
        followFlags.add(request.followRedirects);
        return http.Response(
          jsonEncode(<Map<String, Object?>>[
            <String, Object?>{
              'work_name': 'Proxied Metadata',
              'work_type': 'SOU',
            },
          ]),
          200,
          headers: const <String, String>{'content-type': 'application/json'},
        );
      });

      final client = DLsiteClient(
        httpClient: directClient,
        jpProxyClient: proxyClient,
        clock: () => fixedNow,
      );
      final metadata = await client.fetchPublicMetadata('RJ01000010');
      expect(metadata, isNotNull);
      expect(metadata!.title, 'Proxied Metadata');
      expect(followFlags, everyElement(isFalse));

      await expectLater(
        client.fetchPublicMetadata('RJ01000011'),
        throwsA(isA<UpstreamError>()),
      );
    });

    test('caps ziptree recursion depth and entry count while returning redacted signedCookies', () async {
      final deepPayload = <String, Object?>{
        'type': 'file',
        'name': 'too_deep.mp3',
        'hashname': 'hash_deep',
      };
      Map<String, Object?> nested = deepPayload;
      for (var depth = 0; depth < 50; depth++) {
        nested = <String, Object?>{
          'type': 'folder',
          'name': 'd$depth',
          'children': <Map<String, Object?>>[nested],
        };
      }

      final manyNodes = <Map<String, Object?>>[];
      final playfileMap = <String, Object?>{
        'hash_deep': <String, Object?>{
          'type': 'audio',
          'hashname': 'hash_deep',
          'length': 128,
        },
      };
      for (var index = 0; index < 5005; index++) {
        final hash = 'hash_$index';
        manyNodes.add(<String, Object?>{
          'type': 'file',
          'name': 'track_$index.mp3',
          'hashname': hash,
        });
        playfileMap[hash] = <String, Object?>{
          'type': 'audio',
          'hashname': hash,
          'length': 64,
        };
      }

      String? downloadCookieHeader;
      final mockClient = MockClient((request) async {
        if (request.url.path.contains('/download/=/product_id/')) {
          return http.Response('not found', 404);
        }
        if (request.url.path == '/api/v3/download/sign/cookie') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'url': 'https://play.dl.dlsite.com/content/RJ01234567/',
              'cookies': <String, String>{
                'CloudFront-Policy': 'play-policy-secret',
                'CloudFront-Signature': 'play-sig-secret',
              },
            }),
            200,
            headers: const <String, String>{'content-type': 'application/json'},
          );
        }
        if (request.url.path.endsWith('/ziptree.json')) {
          return http.Response(
            jsonEncode(<String, Object?>{
              'tree': <Map<String, Object?>>[nested, ...manyNodes],
              'playfile': playfileMap,
            }),
            200,
            headers: const <String, String>{'content-type': 'application/json'},
          );
        }
        if (request.url.host == 'play.dl.dlsite.com') {
          downloadCookieHeader = request.headers['cookie'];
          return http.Response.bytes(<int>[1, 2, 3, 4], 200);
        }
        return http.Response('unexpected', 500);
      });

      final client = DLsiteClient(
        httpClient: mockClient,
        clock: () => fixedNow,
      );
      final plan = await client.resolveDownloadPlan(
        workCode: 'RJ01234567',
        cookies: <DLsiteCookie>[validSessionCookie()],
      );
      expect(plan, isA<DLsiteZipTreeDownloadPlan>());
      final zipPlan = plan as DLsiteZipTreeDownloadPlan;
      expect(zipPlan.files.length, 5000);
      expect(
        zipPlan.files.any((file) => file.relativePath.contains('too_deep')),
        isFalse,
      );
      expect(zipPlan.signedCookies.length, 2);
      expect(zipPlan.toString(), isNot(contains('play-policy-secret')));
      expect(zipPlan.toString(), isNot(contains('play-sig-secret')));
      expect(zipPlan.toString(), contains('[REDACTED]'));

      final tempDir = Directory.systemTemp.createTempSync(
        'uniseerr_dlsite_zip_dl_',
      );
      addTearDown(() => tempDir.deleteSync(recursive: true));
      final written = await client.downloadFileToPath(
        url: zipPlan.files.first.downloadUrl,
        destination: File(path_package.join(tempDir.path, 'track_0.mp3')),
        cookies: zipPlan.signedCookies,
      );
      expect(written, 4);
      expect(
        downloadCookieHeader,
        contains('CloudFront-Policy=play-policy-secret'),
      );
      expect(
        downloadCookieHeader,
        contains('CloudFront-Signature=play-sig-secret'),
      );
    });

    test('refuses to forward CloudFront signed cookies to arbitrary non-CDN hosts and honors explicit Domain and Path', () async {
      final receivedHeaders = <String, String?>{};
      final tempDir = Directory.systemTemp.createTempSync(
        'uniseerr_dlsite_cf_host_',
      );
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final mockClient = MockClient((request) async {
        if (request.url.path.contains('/no-domain/')) {
          return http.Response(
            '',
            302,
            headers: const <String, String>{
              'location': 'https://evil.example.com/archive.zip',
              'set-cookie':
                  'CloudFront-Policy=signed-pol; Path=/; Secure, '
                  'CloudFront-Signature=signed-sig; Path=/; Secure',
            },
          );
        }
        if (request.url.path.contains('/explicit-domain/')) {
          return http.Response(
            '',
            302,
            headers: const <String, String>{
              'location': 'https://partner-cdn.example.net/works/item.zip',
              'set-cookie': 'CloudFront-Policy=scoped-pol; Domain=partner-cdn.example.net; Path=/works/; Secure',
            },
          );
        }
        if (request.url.host == 'partner-cdn.example.net') {
          receivedHeaders['partner'] = request.headers['cookie'];
          return http.Response(
            '',
            302,
            headers: const <String, String>{
              'location': 'https://other.example.net/works/item.zip',
            },
          );
        }
        receivedHeaders[request.url.host] = request.headers['cookie'];
        return http.Response.bytes(<int>[9, 8, 7], 200);
      });

      final client = DLsiteClient(
        httpClient: mockClient,
        clock: () => fixedNow,
      );
      await client.downloadFileToPath(
        url: Uri.parse(
          'https://www.dlsite.com/maniax/download/no-domain/RJ01234567.zip',
        ),
        destination: File(path_package.join(tempDir.path, 'evil.zip')),
        cookies: <DLsiteCookie>[validSessionCookie()],
      );
      expect(receivedHeaders['evil.example.com'], isNull);

      await client.downloadFileToPath(
        url: Uri.parse(
          'https://www.dlsite.com/maniax/download/explicit-domain/RJ01234567.zip',
        ),
        destination: File(path_package.join(tempDir.path, 'partner.zip')),
        cookies: <DLsiteCookie>[validSessionCookie()],
      );
      expect(receivedHeaders['partner'], 'CloudFront-Policy=scoped-pol');
      expect(receivedHeaders['other.example.net'], isNull);
    });

    test('honors Max-Age=0, expired Expires, overflowed Max-Age, and Path/Domain scoping while redacting rotated Set-Cookie values', () async {
      final redactor = SecretRedactor();
      String? secondHopCookie;
      String? pageSecondHopCookie;
      final tempDir = Directory.systemTemp.createTempSync(
        'uniseerr_dlsite_cookie_ops_',
      );
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final mockClient = MockClient((request) async {
        if (request.url.path == '/step1') {
          return http.Response(
            '',
            302,
            headers: const <String, String>{
              'location': 'https://www.dlsite.com/step2',
              'set-cookie':
                  '__DLsite_SID=; Max-Age=0; Path=/, '
                  'expired_tok=stale-expired-token; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/, '
                  'overflow_tok=overflow-secret-token; Max-Age=9223372036854775; Path=/, '
                  'rotated_tok=rotated-dl-secret-999; Path=/; Secure, '
                  'scoped_tok=restricted-only-token; Path=/restricted; Secure, '
                  'other_sub=other-sub-token; Domain=sub.dlsite.com; Path=/; Secure, '
                  'CloudFront-Signature=rotated-cf-sig-888; Path=/; Secure',
            },
          );
        }
        if (request.url.path == '/step2') {
          secondHopCookie = request.headers['cookie'];
          return http.Response.bytes(<int>[1, 2], 200);
        }
        if (request.url.path.contains('/download/=/product_id/')) {
          return http.Response(
            '',
            302,
            headers: const <String, String>{
              'location': 'https://www.dlsite.com/maniax/download/step2/RJ01234567.html',
              'set-cookie': '__DLsite_SID=page-rotated-secret-777; Domain=.dlsite.com; Path=/; Secure',
            },
          );
        }
        pageSecondHopCookie = request.headers['cookie'];
        return http.Response(
          '<a href="/maniax/download/=/number/1/product_id/RJ01234567.html">Vol 1</a>',
          200,
          headers: const <String, String>{'content-type': 'text/html'},
        );
      });

      final client = DLsiteClient(
        httpClient: mockClient,
        secretRedactor: redactor,
        clock: () => fixedNow,
      );
      await client.downloadFileToPath(
        url: Uri.parse('https://www.dlsite.com/step1'),
        destination: File(path_package.join(tempDir.path, 'file.zip')),
        cookies: <DLsiteCookie>[
          validSessionCookie(),
          DLsiteCookie(
            name: 'expired_tok',
            value: 'old-expired-token',
            domain: '.dlsite.com',
            expiresAt: futureExpiry,
          ),
        ],
      );

      expect(secondHopCookie, isNot(contains('__DLsite_SID=')));
      expect(secondHopCookie, isNot(contains('expired_tok=')));
      expect(secondHopCookie, isNot(contains('overflow_tok=')));
      expect(secondHopCookie, isNot(contains('scoped_tok=')));
      expect(secondHopCookie, isNot(contains('other_sub=')));
      expect(secondHopCookie, contains('rotated_tok=rotated-dl-secret-999'));

      await client.resolveDownloadPlan(
        workCode: 'RJ01234567',
        cookies: <DLsiteCookie>[validSessionCookie()],
      );
      expect(
        pageSecondHopCookie,
        contains('__DLsite_SID=page-rotated-secret-777'),
      );

      for (final secret in const <String>[
        'rotated-dl-secret-999',
        'rotated-cf-sig-888',
        'page-rotated-secret-777',
        'stale-expired-token',
        'overflow-secret-token',
        'restricted-only-token',
        'other-sub-token',
      ]) {
        expect(
          redactor.redactString('leaked $secret'),
          'leaked [REDACTED]',
          reason: 'Expected secret "$secret" to be redacted',
        );
      }
    });

    test(
      'maps malformed Location and Content-Disposition headers to DomainError',
      () async {
        final badLocationClient = MockClient((request) async {
          return http.Response(
            '',
            302,
            headers: const <String, String>{'location': 'http://[::1'},
          );
        });
        final clientWithBadLocation = DLsiteClient(
          httpClient: badLocationClient,
          clock: () => fixedNow,
        );
        final tempDir = Directory.systemTemp.createTempSync(
          'uniseerr_dlsite_bad_hdr_',
        );
        addTearDown(() => tempDir.deleteSync(recursive: true));

        await expectLater(
          clientWithBadLocation.downloadFileToPath(
            url: Uri.parse('https://www.dlsite.com/maniax/download/file.zip'),
            destination: File(path_package.join(tempDir.path, 'out.zip')),
            cookies: <DLsiteCookie>[validSessionCookie()],
          ),
          throwsA(isA<ForbiddenError>()),
        );
        await expectLater(
          clientWithBadLocation.resolveDownloadPlan(
            workCode: 'RJ01234567',
            cookies: <DLsiteCookie>[validSessionCookie()],
          ),
          throwsA(isA<ForbiddenError>()),
        );

        final badDispositionClient = MockClient((request) async {
          return http.Response.bytes(
            <int>[1, 2, 3],
            200,
            headers: const <String, String>{
              'content-type': 'application/zip',
              'content-disposition': "attachment; filename*=UTF-8''%ZZ.zip",
            },
          );
        });
        final clientWithBadDisposition = DLsiteClient(
          httpClient: badDispositionClient,
          clock: () => fixedNow,
        );
        await expectLater(
          clientWithBadDisposition.resolveDownloadPlan(
            workCode: 'RJ01234567',
            cookies: <DLsiteCookie>[validSessionCookie()],
          ),
          throwsA(isA<UpstreamError>()),
        );
      },
    );
  });

  group('round 2 audit regressions', () {
    test('rejects symlink destinations and parent directories on download', () async {
      final tempDir = Directory.systemTemp.createTempSync(
        'uniseerr_dlsite_symlink_',
      );
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final realTarget = File(path_package.join(tempDir.path, 'real.zip'))
        ..writeAsStringSync('untouched');
      final symlinkFile = Link(path_package.join(tempDir.path, 'link.zip'));
      final realDir = Directory(path_package.join(tempDir.path, 'real_dir'))
        ..createSync();
      final symlinkDir = Link(path_package.join(tempDir.path, 'link_dir'));

      try {
        symlinkFile.createSync(realTarget.path);
        symlinkDir.createSync(realDir.path);
      } on FileSystemException catch (error) {
        if (Platform.isWindows) {
          markTestSkipped(
            'Creating symlinks requires elevated privileges or Developer Mode '
            'on this Windows host: ${error.message}',
          );
          return;
        }
        rethrow;
      }

      final mockClient = MockClient((request) async {
        return http.Response.bytes(<int>[1, 2, 3, 4], 200);
      });
      final client = DLsiteClient(
        httpClient: mockClient,
        clock: () => fixedNow,
      );

      await expectLater(
        client.downloadFileToPath(
          url: Uri.parse('https://www.dlsite.com/maniax/download/file.zip'),
          destination: File(symlinkFile.path),
          cookies: <DLsiteCookie>[validSessionCookie()],
        ),
        throwsA(isA<ForbiddenError>()),
      );
      expect(realTarget.readAsStringSync(), 'untouched');

      await expectLater(
        client.downloadFileToPath(
          url: Uri.parse('https://www.dlsite.com/maniax/download/file.zip'),
          destination: File(path_package.join(symlinkDir.path, 'nested.zip')),
          cookies: <DLsiteCookie>[validSessionCookie()],
        ),
        throwsA(isA<ForbiddenError>()),
      );
      expect(realDir.listSync(), isEmpty);
    });

    test(
      'cleans up temporary .part file when download stream throws mid-transfer',
      () async {
        final tempDir = Directory.systemTemp.createTempSync(
          'uniseerr_dlsite_part_',
        );
        addTearDown(() => tempDir.deleteSync(recursive: true));

        final failingClient = _StreamingTestClient((request) async {
          return http.StreamedResponse(
            Stream<List<int>>.fromFutures(<Future<List<int>>>[
              Future<List<int>>.value(<int>[1, 2, 3, 4]),
              Future<List<int>>.error(StateError('stream reset mid-download')),
            ]),
            200,
          );
        });

        final client = DLsiteClient(
          httpClient: failingClient,
          clock: () => fixedNow,
        );
        final destination = File(
          path_package.join(tempDir.path, 'interrupted.zip'),
        );

        await expectLater(
          client.downloadFileToPath(
            url: Uri.parse('https://www.dlsite.com/maniax/download/file.zip'),
            destination: destination,
            cookies: <DLsiteCookie>[validSessionCookie()],
          ),
          throwsA(isA<StateError>()),
        );
        expect(destination.existsSync(), isFalse);
        expect(tempDir.listSync(), isEmpty);
      },
    );

    test('maps invalid UTF-8 bytes in product.json to UpstreamError and degrades gracefully in listPurchasedWorks', () async {
      final mockClient = MockClient((request) async {
        if (request.url.path == '/api/v3/content/sales') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'works': <Map<String, Object?>>[
                <String, Object?>{
                  'workno': 'RJ01000099',
                  'sales_date': '2026-05-01',
                },
              ],
            }),
            200,
            headers: const <String, String>{'content-type': 'application/json'},
          );
        }
        if (request.url.path == '/api/v3/content/works') {
          return http.Response(
            jsonEncode(<String, Object?>{'works': <Object>[]}),
            200,
            headers: const <String, String>{'content-type': 'application/json'},
          );
        }
        if (request.url.path.endsWith('/api/=/product.json')) {
          return http.Response.bytes(
            const <int>[0xff, 0xfe, 0x80, 0x81],
            200,
            headers: const <String, String>{'content-type': 'application/json'},
          );
        }
        return http.Response('not found', 404);
      });

      final client = DLsiteClient(
        httpClient: mockClient,
        clock: () => fixedNow,
      );

      await expectLater(
        client.fetchPublicMetadata('RJ01000099'),
        throwsA(isA<UpstreamError>()),
      );

      final works = await client.listPurchasedWorks(
        cookies: <DLsiteCookie>[validSessionCookie()],
      );
      expect(works.length, 1);
      expect(works.single.workCode, 'RJ01000099');
      expect(works.single.title, 'RJ01000099');
      expect(works.single.category, DLsiteMediaCategory.other);
      expect(works.single.isPlayCompatible, isFalse);
    });
  });
}

final class _StreamingTestClient extends http.BaseClient {
  _StreamingTestClient(this._handler);

  final Future<http.StreamedResponse> Function(http.BaseRequest request)
  _handler;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      _handler(request);
}
