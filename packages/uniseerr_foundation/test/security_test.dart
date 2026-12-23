import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:logging/logging.dart';
import 'package:shelf/shelf.dart' as shelf;
import 'package:test/test.dart';
import 'package:uniseerr_foundation/src/errors/domain_errors.dart';
import 'package:uniseerr_foundation/src/security/argon2_ffi.dart';
import 'package:uniseerr_foundation/src/security/constant_time.dart';
import 'package:uniseerr_foundation/src/security/proxy_trust.dart';
import 'package:uniseerr_foundation/src/security/public_http_client.dart';
import 'package:uniseerr_foundation/src/security/rate_limiter.dart';
import 'package:uniseerr_foundation/src/security/secret_redactor.dart';
import 'package:uniseerr_foundation/src/security/shelf_security_middleware.dart';
import 'package:uniseerr_foundation/src/security/url_policy.dart';

void main() {
  group('DomainError', () {
    test('maps every subclass to its expected HTTP status code', () async {
      final redactor = SecretRedactor(<String>['super-secret-token']);
      final cases = <(DomainError, int)>[
        (const ValidationError('bad input'), 400),
        (const UnauthorizedError('login required'), 401),
        (const ForbiddenError('denied super-secret-token'), 403),
        (const NotFoundError('missing'), 404),
        (const ConflictError('exists'), 409),
        (const UnsupportedMediaTypeError('use json'), 415),
        (
          const RateLimitError('slow down', retryAfter: Duration(seconds: 12)),
          429,
        ),
        (const UpstreamError('bad gateway'), 502),
        (const ServiceUnavailableError('offline'), 503),
      ];

      for (final (error, expectedStatus) in cases) {
        final response = error.toShelfResponse(redactor: redactor);
        expect(response.statusCode, expectedStatus);
        expect(response.headers['cache-control'], 'no-store');
        expect(
          response.headers['content-type'],
          'application/json; charset=utf-8',
        );
        final decoded =
            jsonDecode(await response.readAsString()) as Map<String, Object?>;
        final payload = decoded['error']! as Map<String, Object?>;
        expect(payload['code'], error.code);
        expect(payload['message'].toString(), isNot(contains('super-secret')));
        if (error is RateLimitError) {
          expect(response.headers['retry-after'], '12');
        }
      }
    });
  });

  group('SecretRedactor', () {
    test(
      'redacts secrets, proxy URL passwords, headers, and nested structures',
      () {
        final redactor = SecretRedactor(<String>[
          'abc',
          'short',
          'long-secret-123',
        ]);
        redactor.registerUrl(
          'http://proxyuser:p%40ssword%21@proxy.example:3128',
        );

        // Strings shorter than 4 chars are ignored.
        expect(redactor.redactString('abc stays visible'), 'abc stays visible');
        expect(
          redactor.redactString('value=short leaked=long-secret-123'),
          'value=[REDACTED] leaked=[REDACTED]',
        );
        expect(
          redactor.redactString('raw=p%40ssword%21 decoded=p@ssword!'),
          'raw=[REDACTED] decoded=[REDACTED]',
        );
        expect(
          redactor.redactString(
            'Authorization: Bearer xyz\n'
            'Cookie: sid=999; theme=dark\n'
            'Set-Cookie: sid=999; HttpOnly\n'
            'X-Api-Key: secret-key-value',
          ),
          'Authorization: [REDACTED]\n'
          'Cookie: [REDACTED]\n'
          'Set-Cookie: [REDACTED]\n'
          'X-Api-Key: [REDACTED]',
        );
        // L2: JSON-encoded sensitive headers and quoted raw HTTP header values.
        expect(
          redactor.redactString('{"authorization": "Bearer secret"}'),
          '{"authorization": "[REDACTED]"}',
        );
        expect(
          redactor.redactString(
            '{"X-Api-Key":"api-secret","proxy-authorization":"Basic abc",'
            '"cookie":"a=1","set-cookie":"b=2","public":"ok"}',
          ),
          '{"X-Api-Key":"[REDACTED]","proxy-authorization":"[REDACTED]",'
          '"cookie":"[REDACTED]","set-cookie":"[REDACTED]","public":"ok"}',
        );
        expect(
          redactor.redactString(
            '{"authorization": "Bearer \\"quoted\\" secret", "note": "safe"}',
          ),
          '{"authorization": "[REDACTED]", "note": "safe"}',
        );
        expect(
          redactor.redactString('Cookie: "a=1"; leaked=secret-value'),
          'Cookie: [REDACTED]',
        );

        final nested = <String, Object?>{
          'authorization': 'Bearer top-secret',
          'message': 'contains long-secret-123',
          'items': <Object?>[
            'p@ssword!',
            <String, Object?>{'X-Api-Key': 'hidden', 'note': 'ok'},
          ],
        };
        final redacted = redactor.redactValue(nested)! as Map<Object?, Object?>;
        expect(redacted['authorization'], '[REDACTED]');
        expect(redacted['message'], 'contains [REDACTED]');
        final items = redacted['items']! as List<Object?>;
        expect(items[0], '[REDACTED]');
        final inner = items[1]! as Map<Object?, Object?>;
        expect(inner['X-Api-Key'], '[REDACTED]');
        expect(inner['note'], 'ok');
        // Original structure is not mutated.
        expect(nested['authorization'], 'Bearer top-secret');
      },
    );
  });

  group('Constant-time helpers and HMAC webhook signing', () {
    test('compares strings and bytes accurately', () {
      expect(
        sha256Hex('hello'),
        '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
      );
      expect(constantTimeEqualsBytes(<int>[1, 2, 3], <int>[1, 2, 3]), isTrue);
      expect(constantTimeEqualsBytes(<int>[1, 2, 3], <int>[1, 2, 4]), isFalse);
      expect(constantTimeEqualsBytes(<int>[1, 2], <int>[1, 2, 3]), isFalse);
      expect(constantTimeEqualsString('token-a', 'token-a'), isTrue);
      expect(constantTimeEqualsString('token-a', 'token-b'), isFalse);
      expect(constantTimeEqualsString('short', 'much-longer-token'), isFalse);
    });

    test('signs and verifies timestamped HMAC webhooks with replay protection', () {
      final now = DateTime.utc(2026, 6, 1, 12, 0, 0);
      final timestamp = '${now.millisecondsSinceEpoch ~/ 1000}';
      final body = utf8.encode('{"event":"completed"}');
      const secret = 'webhook-signing-secret';

      final signature = HmacWebhookSigner.sign(
        secret: secret,
        timestamp: timestamp,
        body: body,
      );
      expect(signature, startsWith('sha256='));

      expect(
        HmacWebhookSigner.verify(
          secret: secret,
          signatureHeader: signature,
          timestampHeader: timestamp,
          body: body,
          clock: () => now,
        ),
        isTrue,
      );

      // Replay outside window (past and future).
      expect(
        HmacWebhookSigner.verify(
          secret: secret,
          signatureHeader: signature,
          timestampHeader: timestamp,
          body: body,
          maxSkew: const Duration(seconds: 60),
          clock: () => now.add(const Duration(seconds: 61)),
        ),
        isFalse,
      );
      expect(
        HmacWebhookSigner.verify(
          secret: secret,
          signatureHeader: signature,
          timestampHeader: timestamp,
          body: body,
          maxSkew: const Duration(seconds: 60),
          clock: () => now.subtract(const Duration(seconds: 61)),
        ),
        isFalse,
      );

      // Tampered body, wrong prefix, malformed timestamp, missing secret.
      expect(
        HmacWebhookSigner.verify(
          secret: secret,
          signatureHeader: signature,
          timestampHeader: timestamp,
          body: utf8.encode('{"event":"tampered"}'),
          clock: () => now,
        ),
        isFalse,
      );
      expect(
        HmacWebhookSigner.verify(
          secret: secret,
          signatureHeader: signature.replaceFirst('sha256=', 'sha1='),
          timestampHeader: timestamp,
          body: body,
          clock: () => now,
        ),
        isFalse,
      );
      expect(
        HmacWebhookSigner.verify(
          secret: secret,
          signatureHeader: signature,
          timestampHeader: '+$timestamp',
          body: body,
          clock: () => now,
        ),
        isFalse,
      );
      expect(
        HmacWebhookSigner.verify(
          secret: '',
          signatureHeader: signature,
          timestampHeader: timestamp,
          body: body,
          clock: () => now,
        ),
        isFalse,
      );
      // M3: Out-of-range 13+ digit timestamps return false instead of throwing.
      for (final extremeTimestamp in <String>[
        '8640000000001',
        '9999999999999',
        '99999999999999999999',
      ]) {
        expect(
          HmacWebhookSigner.verify(
            secret: secret,
            signatureHeader: signature,
            timestampHeader: extremeTimestamp,
            body: body,
            clock: () => now,
          ),
          isFalse,
          reason: 'Timestamp $extremeTimestamp should return false',
        );
      }
    });
  });

  group('URL and IP policy', () {
    test(
      'normalizeOrigin normalizes valid origins and rejects unsafe ones',
      () {
        expect(
          normalizeOrigin('HTTPS://Example.COM:443/path'),
          'https://example.com',
        );
        expect(normalizeOrigin('http://example.com:80'), 'http://example.com');
        expect(
          normalizeOrigin('https://example.com:8443/a'),
          'https://example.com:8443',
        );
        expect(
          normalizeOrigin('http://[2001:DB8::1]:80/test'),
          'http://[2001:db8::1]',
        );
        expect(
          normalizeOrigin('https://[2001:db8::1]:8443/test'),
          'https://[2001:db8::1]:8443',
        );

        expect(normalizeOrigin('ftp://example.com'), isNull);
        expect(normalizeOrigin('https://user:pass@example.com'), isNull);
        expect(normalizeOrigin('https://@example.com'), isNull);
        expect(normalizeOrigin('https://example.com\\@evil.com'), isNull);
        expect(normalizeOrigin('https://example.com\r\nInjected: 1'), isNull);
        expect(normalizeOrigin('https://example.com:0'), isNull);
        expect(normalizeOrigin('https://example.com:70000'), isNull);
        expect(normalizeOrigin('https://example.com:abc'), isNull);
        expect(normalizeOrigin('https://example.com:'), isNull);
      },
    );

    test('isPublicIpAddress blocks all reserved, private, CGNAT, and mapped ranges', () {
      final blocked = <String>[
        '0.0.0.0',
        '10.0.0.1',
        '100.64.0.1',
        '100.127.255.254',
        '127.0.0.1',
        '169.254.169.254',
        '172.16.0.1',
        '172.31.255.254',
        '192.0.2.1',
        '192.168.1.1',
        '198.18.0.1',
        '198.51.100.1',
        '203.0.113.1',
        '224.0.0.1',
        '240.0.0.1',
        '255.255.255.255',
        '::',
        '::1',
        '::127.0.0.1',
        '::ffff:127.0.0.1',
        '::ffff:10.0.0.5',
        '::ffff:100.64.1.2',
        '::ffff:192.168.1.10',
        'fc00::1',
        'fd12:3456::1',
        'fe80::1',
        'fec0::1',
        'ff02::1',
        '2001:db8::1',
        '2001:0000::1',
        '2002:0a00:0001::1',
        '64:ff9b::1',
      ];
      for (final ip in blocked) {
        expect(
          isPublicIpAddress(InternetAddress(ip)),
          isFalse,
          reason: '$ip should be blocked',
        );
      }

      final allowed = <String>[
        '1.1.1.1',
        '8.8.8.8',
        '93.184.216.34',
        '100.63.255.255',
        '100.128.0.1',
        '2606:2800:220:1:248:1893:25c8:1946',
        '::ffff:93.184.216.34',
      ];
      for (final ip in allowed) {
        expect(
          isPublicIpAddress(InternetAddress(ip)),
          isTrue,
          reason: '$ip should be allowed',
        );
      }
    });

    test(
      'validatePublicHttpUrl enforces scheme, host allowlist, and IP checks',
      () {
        expect(validatePublicHttpUrl('http://example.com/a'), isNotNull);
        expect(
          validatePublicHttpUrl('http://example.com/a', httpsOnly: true),
          isNull,
        );
        expect(
          validatePublicHttpUrl(
            'https://sub.example.com/a',
            allowedHosts: <String>{'example.com'},
          ),
          isNotNull,
        );
        expect(
          validatePublicHttpUrl(
            'https://sub.example.com/a',
            allowedHosts: <String>{'example.com'},
            exactHostOnly: true,
          ),
          isNull,
        );
        expect(
          validatePublicHttpUrl(
            'https://example.com/a',
            allowedHosts: <String>{},
          ),
          isNull,
        );
        expect(validatePublicHttpUrl('http://127.0.0.1/a'), isNull);
        expect(validatePublicHttpUrl('http://[::ffff:127.0.0.1]/a'), isNull);
        expect(validatePublicHttpUrl('http://2130706433/a'), isNull);
        expect(validatePublicHttpUrl('http://0x7f000001/a'), isNull);

        // H2: Trailing dots and empty labels fail closed or normalize cleanly.
        expect(validatePublicHttpUrl('https://127.0.0.1./'), isNull);
        expect(validatePublicHttpUrl('https://2130706433./'), isNull);
        expect(validatePublicHttpUrl('https://0x7f000001./'), isNull);
        expect(validatePublicHttpUrl('https://./'), isNull);
        expect(validatePublicHttpUrl('https://example..com/'), isNull);
        expect(validatePublicHttpUrl('https://example.com../'), isNull);
        expect(validatePublicHttpUrl('https://.example.com/'), isNull);
        expect(
          validatePublicHttpUrl('https://example.com./path')?.host,
          'example.com',
        );
        expect(normalizeOrigin('https://example.com./'), 'https://example.com');
        expect(normalizeOrigin('https://./'), isNull);
      },
    );
  });

  group('TrustedProxyPolicy and IP normalization', () {
    test('fails closed when TRUSTED_PROXIES contains any invalid entry', () {
      final mixed = TrustedProxyPolicy.parse('10.0.0.0/8, not-a-cidr');
      expect(mixed.isConfigured, isTrue);
      expect(mixed.invalidEntries, <String>['not-a-cidr']);
      expect(mixed.isTrusted('10.0.0.5'), isFalse);

      final commaOnly = TrustedProxyPolicy.parse(' , , ');
      expect(commaOnly.isConfigured, isTrue);
      expect(commaOnly.networks, isEmpty);
      expect(commaOnly.isTrusted('10.0.0.5'), isFalse);

      final empty = TrustedProxyPolicy.parse(null);
      expect(empty.isConfigured, isFalse);
      expect(empty.isTrusted('127.0.0.1'), isFalse);

      final valid = TrustedProxyPolicy.parse('10.0.0.0/8, fd00::/8');
      expect(valid.isTrusted('10.2.3.4'), isTrue);
      expect(valid.isTrusted('::ffff:10.2.3.4'), isTrue);
      expect(valid.isTrusted('fd00::42'), isTrue);
      expect(valid.isTrusted('192.168.1.1'), isFalse);
    });

    test(
      'extractClientIp parses multiple X-Forwarded-For lines right-to-left',
      () {
        final policy = TrustedProxyPolicy.parse('10.0.0.0/8, 172.16.0.0/12');
        final clientIp = extractClientIp(
          directHost: '10.0.0.1',
          forwardedForHeaderLines: <String>[
            '198.51.100.99, 203.0.113.10',
            '172.16.0.5, 10.0.0.2',
          ],
          policy: policy,
        );
        expect(clientIp, '203.0.113.10');

        // Untrusted direct peer cannot spoof X-Forwarded-For.
        final spoofed = extractClientIp(
          directHost: '93.184.216.34',
          forwardedForHeaderLines: <String>['1.2.3.4'],
          policy: policy,
        );
        expect(spoofed, '93.184.216.34');
      },
    );

    test(
      'extractRequestOrigin honors publicBaseUrl and trusted forwarded hops',
      () {
        final policy = TrustedProxyPolicy.parse('10.0.0.0/8');
        expect(
          extractRequestOrigin(
            requestUri: Uri.parse('http://internal:8080/api/status'),
            directHost: '10.0.0.1',
            forwardedHostLines: <String>['evil.example, app.example.com'],
            forwardedProtocolLines: <String>['http, https'],
            policy: policy,
          ),
          'https://app.example.com',
        );
        expect(
          extractRequestOrigin(
            requestUri: Uri.parse('http://internal:8080/api/status'),
            directHost: '10.0.0.1',
            forwardedHostLines: <String>['app.example.com'],
            forwardedProtocolLines: <String>['https'],
            policy: policy,
            publicBaseUrl: 'https://canonical.example.com:443',
          ),
          'https://canonical.example.com',
        );
        // Invalid publicBaseUrl fails closed instead of falling back.
        expect(
          extractRequestOrigin(
            requestUri: Uri.parse('http://internal:8080/api/status'),
            directHost: '10.0.0.1',
            forwardedHostLines: <String>['app.example.com'],
            forwardedProtocolLines: <String>['https'],
            policy: policy,
            publicBaseUrl: 'javascript:alert(1)',
          ),
          isNull,
        );
      },
    );

    test(
      'normalizeRateLimitIp masks IPv6 to /64 and unwraps IPv4-mapped IPv6',
      () {
        expect(normalizeRateLimitIp('::ffff:93.184.216.34'), '93.184.216.34');
        expect(normalizeRateLimitIp('::1'), '::1');
        expect(
          normalizeRateLimitIp('2001:db8:abcd:1::1'),
          '2001:0db8:abcd:0001::/64',
        );
        expect(
          normalizeRateLimitIp('2001:db8:abcd:1:ffff:ffff:ffff:ffff'),
          '2001:0db8:abcd:0001::/64',
        );
      },
    );
  });

  group('BoundedRateLimiter', () {
    test('enforces sliding window, IPv6 /64 grouping, and LRU eviction', () {
      var now = DateTime.utc(2026, 6, 1, 12, 0, 0);
      final limiter = BoundedRateLimiter(
        maxRequests: 2,
        window: const Duration(seconds: 60),
        maxBuckets: 2,
        normalizeIpKeys: true,
        clock: () => now,
      );

      limiter.check('2001:db8::1');
      limiter.check('2001:db8::2');
      expect(
        () => limiter.check('2001:db8::3'),
        throwsA(isA<RateLimitError>()),
      );

      // Adding two more distinct buckets evicts the oldest (2001:db8::/64).
      limiter.check('1.1.1.1');
      limiter.check('8.8.8.8');
      expect(limiter.bucketCount, 2);
      // 2001:db8::/64 was evicted so it can now proceed immediately.
      limiter.check('2001:db8::4');
      expect(limiter.bucketCount, 2);

      now = now.add(const Duration(seconds: 61));
      limiter.check('2001:db8::5');
    });
  });

  group('PublicHttpClient and NoRedirectHttpClient', () {
    late HttpServer server;

    setUp(() async {
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((request) async {
        switch (request.uri.path) {
          case '/redirect-loopback':
            request.response
              ..statusCode = HttpStatus.found
              ..headers.set(
                HttpHeaders.locationHeader,
                'http://127.0.0.1:${server.port}/secret',
              );
            await request.response.close();
          case '/redirect-cross-origin':
            request.response
              ..statusCode = HttpStatus.found
              ..headers.set(
                HttpHeaders.locationHeader,
                'http://origin-b.example:${server.port}/echo-headers',
              );
            await request.response.close();
          case '/redirect-same-origin':
            request.response
              ..statusCode = HttpStatus.found
              ..headers.set(HttpHeaders.locationHeader, '/echo-headers');
            await request.response.close();
          case '/redirect-hop-1':
            request.response
              ..statusCode = HttpStatus.found
              ..headers.set(HttpHeaders.locationHeader, '/redirect-hop-2');
            await request.response.close();
          case '/redirect-hop-2':
            request.response
              ..statusCode = HttpStatus.found
              ..headers.set(HttpHeaders.locationHeader, '/echo-headers');
            await request.response.close();
          case '/slow':
            await Future<void>.delayed(const Duration(milliseconds: 500));
            request.response
              ..statusCode = HttpStatus.ok
              ..write('too late');
            await request.response.close();
          case '/redirect-stalled-body':
            request.response
              ..statusCode = HttpStatus.found
              ..bufferOutput = false
              ..headers.set(HttpHeaders.locationHeader, '/echo-headers');
            request.response.write('partial');
            await request.response.flush();
            await Future<void>.delayed(const Duration(seconds: 5));
            try {
              await request.response.close();
            } on Object {
              // Client cancelled the discarded redirect stream.
            }
          case '/oversized-declared':
            request.response
              ..statusCode = HttpStatus.ok
              ..bufferOutput = false
              ..contentLength = 1024 * 1024;
            request.response.write('partial');
            await request.response.flush();
            await Future<void>.delayed(const Duration(seconds: 5));
            try {
              await request.response.close();
            } on Object {
              // Client cancelled the rejected oversized response stream.
            }
          case '/slow-drip':
            request.response
              ..statusCode = HttpStatus.ok
              ..bufferOutput = false;
            for (var index = 0; index < 8; index++) {
              request.response.write('x');
              try {
                await request.response.flush();
              } on Object {
                break;
              }
              await Future<void>.delayed(const Duration(milliseconds: 50));
            }
            try {
              await request.response.close();
            } on Object {
              // Client enforced absolute deadline.
            }
          case '/redirect-307':
            request.response
              ..statusCode = HttpStatus.temporaryRedirect
              ..headers.set(HttpHeaders.locationHeader, '/echo-method');
            await request.response.close();
          case '/redirect-302-post':
            request.response
              ..statusCode = HttpStatus.found
              ..headers.set(HttpHeaders.locationHeader, '/echo-method');
            await request.response.close();
          case '/echo-headers':
            final headers = <String, String>{};
            request.headers.forEach((name, values) {
              headers[name] = values.join(', ');
            });
            request.response
              ..headers.contentType = ContentType.json
              ..headers.set('set-cookie', 'session=should-not-persist')
              ..write(jsonEncode(headers));
            await request.response.close();
          case '/echo-method':
            final body = await utf8.decoder.bind(request).join();
            request.response
              ..headers.contentType = ContentType.json
              ..write(
                jsonEncode(<String, String>{
                  'method': request.method,
                  'body': body,
                }),
              );
            await request.response.close();
          case '/oversized-stream':
            request.response.bufferOutput = false;
            final chunk = List<int>.filled(512, 0x41);
            for (var index = 0; index < 8; index++) {
              request.response.add(chunk);
            }
            await request.response.close();
          default:
            request.response
              ..statusCode = HttpStatus.ok
              ..write('ok');
            await request.response.close();
        }
      });
    });

    tearDown(() async {
      await server.close(force: true);
    });

    PublicHttpClient createPinnedTestClient({
      DnsLookup? dnsLookup,
      int maxResponseBytes = 1024 * 1024,
      int maxRedirects = 5,
      Duration timeout = const Duration(seconds: 30),
    }) {
      return PublicHttpClient(
        maxResponseBytes: maxResponseBytes,
        maxRedirects: maxRedirects,
        timeout: timeout,
        dnsLookup:
            dnsLookup ??
            (_) async => <InternetAddress>[InternetAddress('93.184.216.34')],
        socketConnector: (_, _, {timeout}) => Socket.connect(
          InternetAddress.loopbackIPv4,
          server.port,
          timeout: timeout,
        ),
      );
    }

    test('blocks DNS rebinding and non-public resolution results', () async {
      final client = createPinnedTestClient(
        dnsLookup: (_) async => <InternetAddress>[
          InternetAddress('93.184.216.34'),
          InternetAddress('127.0.0.1'),
        ],
      );
      addTearDown(client.close);

      await expectLater(
        client.get(Uri.parse('http://rebind.example/')),
        throwsA(isA<ForbiddenError>()),
      );

      final emptyDnsClient = createPinnedTestClient(
        dnsLookup: (_) async => const <InternetAddress>[],
      );
      addTearDown(emptyDnsClient.close);

      await expectLater(
        emptyDnsClient.get(Uri.parse('http://empty.example/')),
        throwsA(isA<ForbiddenError>()),
      );
    });

    test('blocks redirect to loopback address', () async {
      final client = createPinnedTestClient();
      addTearDown(client.close);

      await expectLater(
        client.get(
          Uri.parse('http://origin-a.example:${server.port}/redirect-loopback'),
        ),
        throwsA(isA<ForbiddenError>()),
      );
    });

    test('strips credentials on cross-origin redirect and preserves on same-origin', () async {
      final client = createPinnedTestClient();
      addTearDown(client.close);

      final crossResponse = await client.get(
        Uri.parse(
          'http://origin-a.example:${server.port}/redirect-cross-origin',
        ),
        headers: const <String, String>{
          'Authorization': 'Bearer top-secret',
          'Cookie': 'sid=123',
          'X-Api-Key': 'api-key-123',
        },
      );
      final crossHeaders =
          jsonDecode(crossResponse.body) as Map<String, Object?>;
      expect(crossHeaders.containsKey('authorization'), isFalse);
      expect(crossHeaders.containsKey('cookie'), isFalse);
      expect(crossHeaders.containsKey('x-api-key'), isFalse);

      // Persistent cookies from previous response are not replayed.
      final sameResponse = await client.get(
        Uri.parse(
          'http://origin-a.example:${server.port}/redirect-same-origin',
        ),
        headers: const <String, String>{'Authorization': 'Bearer keep-me'},
      );
      final sameHeaders = jsonDecode(sameResponse.body) as Map<String, Object?>;
      expect(sameHeaders['authorization'], 'Bearer keep-me');
      expect(sameHeaders.containsKey('cookie'), isFalse);
    });

    test('handles 302 and 307 redirect method semantics', () async {
      final client = createPinnedTestClient();
      addTearDown(client.close);

      final redirected302 = await client.post(
        Uri.parse('http://origin-a.example:${server.port}/redirect-302-post'),
        body: 'payload',
      );
      final body302 = jsonDecode(redirected302.body) as Map<String, Object?>;
      expect(body302['method'], 'GET');
      expect(body302['body'], '');

      final redirected307 = await client.post(
        Uri.parse('http://origin-a.example:${server.port}/redirect-307'),
        body: 'payload',
      );
      final body307 = jsonDecode(redirected307.body) as Map<String, Object?>;
      expect(body307['method'], 'POST');
      expect(body307['body'], 'payload');
    });

    test('enforces streaming response byte cap', () async {
      final client = createPinnedTestClient(maxResponseBytes: 1024);
      addTearDown(client.close);

      await expectLater(
        client.get(
          Uri.parse('http://origin-a.example:${server.port}/oversized-stream'),
        ),
        throwsA(isA<UpstreamError>()),
      );
    });

    test(
      'respects request.followRedirects and min(client, request) maxRedirects',
      () async {
        final client = createPinnedTestClient(maxRedirects: 5);
        addTearDown(client.close);

        // H1: followRedirects == false returns the 3xx response directly.
        final noFollowRequest = http.Request(
          'GET',
          Uri.parse(
            'http://origin-a.example:${server.port}/redirect-same-origin',
          ),
        )..followRedirects = false;
        final redirectResponse = await client.send(noFollowRequest);
        expect(redirectResponse.statusCode, HttpStatus.found);
        expect(redirectResponse.headers['location'], '/echo-headers');
        await redirectResponse.stream.drain<void>();

        // H1: request.maxRedirects caps redirects below client.maxRedirects.
        final limitedRequest = http.Request(
          'GET',
          Uri.parse('http://origin-a.example:${server.port}/redirect-hop-1'),
        )..maxRedirects = 1;
        await expectLater(
          client.send(limitedRequest),
          throwsA(isA<UpstreamError>()),
        );
      },
    );

    test('destroys raw socket on TLS handshake failure and maps timeouts to UpstreamError', () async {
      Socket? createdSocket;
      final tlsFailClient = PublicHttpClient(
        timeout: const Duration(seconds: 2),
        dnsLookup: (_) async => <InternetAddress>[
          InternetAddress('93.184.216.34'),
        ],
        socketConnector: (_, _, {timeout}) async {
          createdSocket = await Socket.connect(
            InternetAddress.loopbackIPv4,
            server.port,
            timeout: timeout,
          );
          return createdSocket!;
        },
      );
      addTearDown(tlsFailClient.close);

      await expectLater(
        tlsFailClient.get(
          Uri.parse('https://tls-fail.example:${server.port}/'),
        ),
        throwsA(isA<HandshakeException>()),
      );
      expect(createdSocket, isNotNull);
      await createdSocket!.done.timeout(const Duration(seconds: 2));

      final timeoutClient = createPinnedTestClient(
        timeout: const Duration(milliseconds: 100),
      );
      addTearDown(timeoutClient.close);
      await expectLater(
        timeoutClient.get(
          Uri.parse('http://origin-a.example:${server.port}/slow'),
        ),
        throwsA(isA<UpstreamError>()),
      );
    });

    test('NoRedirectHttpClient connects to loopback, streams body, honors proxy override, and maps timeout', () async {
      var proxyCalled = false;
      final client = NoRedirectHttpClient(
        maxResponseBytes: 1024,
        findProxy: (_) {
          proxyCalled = true;
          return 'DIRECT';
        },
      );
      addTearDown(client.close);

      final response = await client.send(
        http.Request(
          'GET',
          Uri.parse('http://127.0.0.1:${server.port}/redirect-same-origin'),
        ),
      );
      expect(response.statusCode, HttpStatus.found);
      expect(proxyCalled, isTrue);
      await response.stream.drain<void>();

      // M5: StreamedRequest body is streamed without buffering.
      final streamedRequest = http.StreamedRequest(
        'POST',
        Uri.parse('http://127.0.0.1:${server.port}/echo-method'),
      );
      streamedRequest.headers['content-type'] = 'text/plain';
      unawaited(() async {
        streamedRequest.sink.add(utf8.encode('chunk-one-'));
        streamedRequest.sink.add(utf8.encode('chunk-two'));
        await streamedRequest.sink.close();
      }());
      final streamedResponse = await client.send(streamedRequest);
      final streamedBody = jsonDecode(
        await streamedResponse.stream.bytesToString(),
      ) as Map<String, Object?>;
      expect(streamedBody['method'], 'POST');
      expect(streamedBody['body'], 'chunk-one-chunk-two');

      final timeoutClient = NoRedirectHttpClient(
        timeout: const Duration(milliseconds: 100),
      );
      addTearDown(timeoutClient.close);
      await expectLater(
        timeoutClient.get(Uri.parse('http://127.0.0.1:${server.port}/slow')),
        throwsA(isA<UpstreamError>()),
      );
    });

    test('aborts cleanly on header or stream failure without uncaught async errors', () async {
      final uncaughtErrors = <Object>[];
      await runZonedGuarded(
        () async {
          final noRedirectClient = NoRedirectHttpClient();
          addTearDown(noRedirectClient.close);

          final badHeaderRequest = http.Request(
            'GET',
            Uri.parse('http://127.0.0.1:${server.port}/'),
          )..headers['X-Bad'] = 'line1\r\nline2';
          await expectLater(
            noRedirectClient.send(badHeaderRequest),
            throwsA(anything),
          );

          final failingStreamRequest = http.StreamedRequest(
            'POST',
            Uri.parse('http://127.0.0.1:${server.port}/echo-method'),
          );
          failingStreamRequest.sink.addError(StateError('stream boom'));
          unawaited(failingStreamRequest.sink.close());
          await expectLater(
            noRedirectClient.send(failingStreamRequest),
            throwsA(isA<StateError>()),
          );

          final publicClient = createPinnedTestClient();
          addTearDown(publicClient.close);
          final badPublicHeader = http.Request(
            'GET',
            Uri.parse('http://origin-a.example:${server.port}/'),
          )..headers['X-Bad'] = 'line1\r\nline2';
          await expectLater(
            publicClient.send(badPublicHeader),
            throwsA(anything),
          );

          await Future<void>.delayed(const Duration(milliseconds: 50));
        },
        (error, _) {
          uncaughtErrors.add(error);
        },
      );
      expect(uncaughtErrors, isEmpty);
    });

    test('cancels stalled redirect bodies, rejects oversized Content-Length promptly, and enforces absolute slow-drip deadline', () async {
      final client = createPinnedTestClient(
        maxResponseBytes: 1024,
        timeout: const Duration(milliseconds: 220),
      );
      addTearDown(client.close);

      final redirectWatch = Stopwatch()..start();
      final redirected = await client.get(
        Uri.parse(
          'http://origin-a.example:${server.port}/redirect-stalled-body',
        ),
      );
      redirectWatch.stop();
      expect(redirected.statusCode, HttpStatus.ok);
      expect(redirectWatch.elapsedMilliseconds, lessThan(1500));

      final oversizedWatch = Stopwatch()..start();
      await expectLater(
        client.get(
          Uri.parse(
            'http://origin-a.example:${server.port}/oversized-declared',
          ),
        ),
        throwsA(isA<UpstreamError>()),
      );
      oversizedWatch.stop();
      expect(oversizedWatch.elapsedMilliseconds, lessThan(1500));

      final dripWatch = Stopwatch()..start();
      await expectLater(
        client.get(
          Uri.parse('http://origin-a.example:${server.port}/slow-drip'),
        ),
        throwsA(isA<UpstreamError>()),
      );
      dripWatch.stop();
      expect(dripWatch.elapsedMilliseconds, lessThan(380));
    });
  });

  group('Argon2FfiHasher', () {
    test('builds valid PHC dummy hash and oversized buffer length', () async {
      final dummy = Argon2FfiHasher.buildDummyHash();
      expect(dummy, startsWith(r'$argon2id$v=19$m=65536,t=3,p=1$'));
      expect(
        Argon2FfiHasher.encodedBufferLength(saltLength: 16, hashLength: 32),
        greaterThan(dummy.length),
      );
      // Must not throw even on platforms without libargon2 installed.
      expect(Argon2FfiHasher.isAvailable(), isA<bool>());
      // L1: Constructor validates parameters before buildDummyHash.
      expect(() => Argon2FfiHasher(saltLength: -1), throwsArgumentError);
      expect(() => Argon2FfiHasher(saltLength: 4), throwsArgumentError);
      expect(() => Argon2FfiHasher(hashLength: -1), throwsArgumentError);
      expect(() => Argon2FfiHasher(hashLength: 8), throwsArgumentError);
      expect(() => Argon2FfiHasher(parallelism: 0), throwsArgumentError);
      expect(
        () => Argon2FfiHasher(parallelism: 2, memoryCostKib: 8),
        throwsArgumentError,
      );
      expect(() => Argon2FfiHasher(timeCost: 0), throwsArgumentError);
      expect(() => Argon2FfiHasher(maxConcurrency: 0), throwsArgumentError);
      expect(() => Argon2FfiHasher(maxPasswordBytes: 0), throwsArgumentError);

      // L1: Passwords exceeding maxPasswordBytes fail with ValidationError
      // (including multi-byte UTF-8).
      final cappedHasher = Argon2FfiHasher(maxPasswordBytes: 8);
      await expectLater(
        cappedHasher.hash('123456789'),
        throwsA(isA<ValidationError>()),
      );
      await expectLater(
        cappedHasher.verify('あいう', dummy),
        throwsA(isA<ValidationError>()),
      );
    });

    test(
      'supports real hash/verify round-trip when libargon2 is available',
      () async {
        if (!Argon2FfiHasher.isAvailable()) {
          return;
        }
        final hasher = Argon2FfiHasher(
          timeCost: 1,
          memoryCostKib: 8192,
          parallelism: 1,
        );
        final encoded = await hasher.hash('correct horse battery staple');
        expect(
          await hasher.verify('correct horse battery staple', encoded),
          isTrue,
        );
        expect(await hasher.verify('wrong password', encoded), isFalse);
        expect(
          await hasher.verifyWithDummyTiming(
            password: 'wrong',
            storedHash: null,
          ),
          isFalse,
        );
      },
    );

    test(
      'verifyWithDummyTiming executes dummy verification for null hash',
      () async {
        final hasher = _RecordingMockHasher();
        final result = await hasher.verifyWithDummyTiming(
          password: 'attempt',
          storedHash: null,
        );
        expect(result, isFalse);
        expect(hasher.verifyCalls, 1);
      },
    );
  });

  group('Shelf security middleware', () {
    test('applies security headers and no-store on sensitive paths and custom predicate', () async {
      final handler = const shelf.Pipeline()
          .addMiddleware(
            securityHeadersMiddleware(
              isNoStorePath: (uri) => uri.path.startsWith('/custom-private'),
            ),
          )
          .addHandler((_) => shelf.Response.ok('ok'));

      for (final sensitivePath in <String>[
        '/api',
        '/api/',
        '/api/items',
        '/api-docs',
        '/api-docs/',
        '/auth',
        '/auth/',
        '/auth/callback',
        '/login',
        '/logout',
        '/setup',
        '/custom-private/token',
      ]) {
        final response = await handler(
          shelf.Request(
            'GET',
            Uri.parse('https://app.example.com$sensitivePath'),
          ),
        );
        expect(response.headers['x-frame-options'], 'DENY');
        expect(response.headers['x-content-type-options'], 'nosniff');
        expect(response.headers['referrer-policy'], 'no-referrer');
        expect(
          response.headers['cache-control'],
          'no-store',
          reason: '$sensitivePath should set Cache-Control: no-store',
        );
        expect(
          response.headers['content-security-policy'],
          contains("script-src 'self'"),
        );
      }

      for (final cacheablePath in <String>['/home', '/login-help']) {
        final pageResponse = await handler(
          shelf.Request(
            'GET',
            Uri.parse('https://app.example.com$cacheablePath'),
          ),
        );
        expect(
          pageResponse.headers.containsKey('cache-control'),
          isFalse,
          reason: '$cacheablePath should not force no-store',
        );
      }
    });

    test('enforces same-origin CSRF, Sec-Fetch-Site, JSON content-type, and bypasses', () async {
      final handler = const shelf.Pipeline()
          .addMiddleware(
            sameOriginCsrfMiddleware(
              proxyPolicy: TrustedProxyPolicy.parse('10.0.0.0/8'),
              webhookExemptPaths: const <String>{'/api/webhooks/incoming'},
              directHostResolver: (_) => '10.0.0.1',
            ),
          )
          .addHandler((_) => shelf.Response.ok('accepted'));

      // Cross-origin rejected.
      final crossOrigin = await handler(
        shelf.Request(
          'POST',
          Uri.parse('http://internal:8080/api/items'),
          headers: const <String, String>{
            'origin': 'https://evil.example',
            'x-forwarded-host': 'app.example.com',
            'x-forwarded-proto': 'https',
            'content-type': 'application/json',
          },
          body: '{}',
        ),
      );
      expect(crossOrigin.statusCode, 403);

      // Bad Sec-Fetch-Site rejected.
      final badFetchSite = await handler(
        shelf.Request(
          'POST',
          Uri.parse('https://app.example.com/api/items'),
          headers: const <String, String>{
            'origin': 'https://app.example.com',
            'sec-fetch-site': 'cross-site',
            'content-type': 'application/json',
          },
          body: '{}',
        ),
      );
      expect(badFetchSite.statusCode, 403);

      // Non-JSON POST rejected with 415.
      final nonJson = await handler(
        shelf.Request(
          'POST',
          Uri.parse('https://app.example.com/api/items'),
          headers: const <String, String>{
            'origin': 'https://app.example.com',
            'content-type': 'application/x-www-form-urlencoded',
          },
          body: 'a=b',
        ),
      );
      expect(nonJson.statusCode, 415);

      // Valid same-origin JSON POST allowed.
      final valid = await handler(
        shelf.Request(
          'POST',
          Uri.parse('http://internal:8080/api/items'),
          headers: const <String, String>{
            'origin': 'https://app.example.com',
            'x-forwarded-host': 'app.example.com',
            'x-forwarded-proto': 'https',
            'sec-fetch-site': 'same-origin',
            'content-type': 'application/json; charset=utf-8',
          },
          body: '{}',
        ),
      );
      expect(valid.statusCode, 200);

      // M4: Machine X-Api-Key / Bearer bypass CSRF origin checks, but still
      // enforce 415 on JSON-body mutation routes without JSON Content-Type.
      final apiKeyMissingContentType = await handler(
        shelf.Request(
          'POST',
          Uri.parse('https://app.example.com/api/items'),
          headers: const <String, String>{'x-api-key': 'machine-key'},
          body: '{}',
        ),
      );
      expect(apiKeyMissingContentType.statusCode, 415);

      final bearerMissingContentType = await handler(
        shelf.Request(
          'POST',
          Uri.parse('https://app.example.com/api/items'),
          headers: const <String, String>{'authorization': 'Bearer tok-123'},
          body: '{}',
        ),
      );
      expect(bearerMissingContentType.statusCode, 415);

      final apiKeyJson = await handler(
        shelf.Request(
          'POST',
          Uri.parse('https://app.example.com/api/items'),
          headers: const <String, String>{
            'x-api-key': 'machine-key',
            'content-type': 'application/json',
          },
          body: '{}',
        ),
      );
      expect(apiKeyJson.statusCode, 200);

      // Webhook exemption allowed without Origin.
      final webhook = await handler(
        shelf.Request(
          'POST',
          Uri.parse('https://app.example.com/api/webhooks/incoming'),
          body: '{}',
        ),
      );
      expect(webhook.statusCode, 200);
    });

    test('domainErrorMiddleware sanitizes unexpected errors and rethrows HijackException', () async {
      final redactor = SecretRedactor(<String>['secret-db-password']);
      final logs = <LogRecord>[];
      final logger = Logger('test.middleware');
      final subscription = logger.onRecord.listen(logs.add);
      addTearDown(subscription.cancel);

      final unexpectedHandler = const shelf.Pipeline()
          .addMiddleware(
            domainErrorMiddleware(redactor: redactor, logger: logger),
          )
          .addHandler((_) => throw StateError('boom secret-db-password'));

      final response = await unexpectedHandler(
        shelf.Request('GET', Uri.parse('https://app.example.com/api/fail')),
      );
      expect(response.statusCode, 500);
      final body = await response.readAsString();
      expect(body, isNot(contains('secret-db-password')));
      expect(body, isNot(contains('StateError')));
      expect(logs.single.message, isNot(contains('secret-db-password')));

      final hijackHandler = const shelf.Pipeline()
          .addMiddleware(domainErrorMiddleware())
          .addHandler((_) => throw const shelf.HijackException());

      await expectLater(
        hijackHandler(
          shelf.Request('GET', Uri.parse('https://app.example.com/ws')),
        ),
        throwsA(isA<shelf.HijackException>()),
      );
    });

    test(
      'PublicHttpClient and NoRedirectHttpClient preserve RFC 9112 Host header',
      () async {
        String? lastHostHeader;
        final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => server.close(force: true));
        server.listen((HttpRequest request) async {
          lastHostHeader = request.headers.value(HttpHeaders.hostHeader);
          request.response
            ..statusCode = HttpStatus.ok
            ..write('ok');
          await request.response.close();
        });

        final noRedirect = NoRedirectHttpClient();
        addTearDown(noRedirect.close);
        final internalResponse = await noRedirect.get(
          Uri.parse('http://127.0.0.1:${server.port}/ping'),
        );
        expect(internalResponse.statusCode, 200);
        expect(lastHostHeader, '127.0.0.1:${server.port}');

        final publicClient = PublicHttpClient(
          dnsLookup: (_) async => <InternetAddress>[
            InternetAddress('93.184.216.34'),
          ],
          socketConnector: (address, port, {timeout}) {
            return Socket.connect(
              InternetAddress.loopbackIPv4,
              server.port,
              timeout: timeout,
            );
          },
        );
        addTearDown(publicClient.close);
        final publicResponse = await publicClient.get(
          Uri.parse('http://example.com:${server.port}/ping'),
        );
        expect(publicResponse.statusCode, 200);
        expect(lastHostHeader, 'example.com:${server.port}');
      },
    );
  });
}

class _RecordingMockHasher implements PasswordHasher {
  int verifyCalls = 0;

  @override
  Future<String> hash(String password) async => 'mock:$password';

  @override
  Future<bool> verify(String password, String encodedHash) async {
    verifyCalls += 1;
    return encodedHash == 'mock:$password';
  }

  @override
  Future<bool> verifyWithDummyTiming({
    required String password,
    required String? storedHash,
  }) async {
    if (storedHash == null || storedHash.isEmpty) {
      await verify(password, Argon2FfiHasher.buildDummyHash());
      return false;
    }
    return verify(password, storedHash);
  }
}
