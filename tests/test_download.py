import datetime
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from download import download


class DownloadTests(unittest.TestCase):
    def test_requested_feed_formats(self):
        cases = (
            ('fabriziosalmi', 'dns', '0----q.tumblr.com', '0----q.tumblr.com'),
            ('threatcrush', 'ip', '66.249.72.138', '66.249.72.138'),
            ('blessedrebus', 'ip', '181.26.64.144', '181.26.64.144'),
            ('netapi ip', 'ip', '1.0.156.207', '1.0.156.207'),
            ('netapi dns', 'dns', '1gogetrichrightnow.com', '1gogetrichrightnow.com'),
            ('threatdefence ip', 'ip', '101.53.80.20', '101.53.80.20'),
            ('threatdefence dns', 'dns', 'api.aliasrobotics.com', 'api.aliasrobotics.com'),
            ('smetcz', 'dns', '0--j.com', '0--j.com'),
            ('phishunt', 'dns', 'https://oilmarkgroup.com/Adobe.html', 'oilmarkgroup.com'),
            ('ctiforecast ip', 'ip', '45.32.151.157', '45.32.151.157'),
            ('ctiforecast dns', 'dns', 'teams-download.buzz', 'teams-download.buzz'),
            ('offseq', 'ip', '1.34.114.213', '1.34.114.213'),
            ('beesting', 'ip', '54.36.173.55', '54.36.173.55'),
            ('bearbuilds', 'ip', '1.1.161.68', '1.1.161.68'),
        )
        for source, kind, line, expected in cases:
            with self.subTest(source=source):
                parser = download.parse_ip if kind == 'ip' else download.parse_dns
                self.assertEqual(str(parser(line)), expected)

    def test_shared_dns_formats(self):
        cases = {
            'Example.COM.': 'example.com',
            '*.Example.COM': 'example.com',
            '0.0.0.0 Example.COM': 'example.com',
            '::1 Example.COM': 'example.com',
            '123\tExample.COM\t2026-11-30T00:00:00Z': 'example.com',
            'example.com,Possible C2 domain': 'example.com',
            '123,"https://user:pass@Example.COM:8443/path,a?x=1",https://report.example.org/123': 'example.com',
            'https://Example.COM/path#fragment': 'example.com',
            'BÜCHER.de': 'xn--bcher-kva.de',
            'mail._domainkey.example.com': 'mail._domainkey.example.com',
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(download.parse_dns(line), expected)

    def test_rejects_non_domains(self):
        for line in (
            '127.0.0.1', '127.0.0.1 localhost.localdomain', 'https://127.0.0.1/path,https://report.example.org',
            'https://[2001:db8::1]/', 'https://[broken/', 'phish_id,url,submission_time',
            'user@example.com', 'example..com', '-bad.example', 'bad-.example',
            'example.com/path', '<html>example.com</html>', 'a' * 64 + '.com',
        ):
            with self.subTest(line=line):
                self.assertIsNone(download.parse_dns(line))

    def test_single_ips_still_normalized(self):
        for line, expected in (
            ('1.2.3.4/32', '1.2.3.4'), ('2001:db8::1/128', '2001:db8::1'),
            ('193.47.62.153\t10', '193.47.62.153'),
            ('2026-11-30\t2026-11-30\t1.2.3.4\tminer', '1.2.3.4'),
        ):
            with self.subTest(line=line):
                self.assertEqual(str(download.parse_ip(line)), expected)
        self.assertIsNone(download.parse_ip('1.2.3.0/24'))

    def test_adblock_keeps_only_simple_domain_block_rules(self):
        self.assertEqual(download.parse_adblock('||Example.COM^'), 'example.com')
        for line in ('@@||example.com^', '||*.example.com^', '||example.com^$important', '||example.com/path^'):
            with self.subTest(line=line):
                self.assertIsNone(download.parse_adblock(line))

    def test_csv_column_extracts_only_the_requested_field(self):
        csv_data = (
            'indicator,type,ip,domain,observed_host\n'
            '1.2.3.4:443,ip-port,1.2.3.4,,wrong.example\n'
            '"irrelevant,description",domain,,Wanted.Example,other.example\n'
            '[2001:db8::1]:443,ip-port,2001:db8::1,,another.example\n'
        )
        for kind, column, expected in (
            ('ip', 'ip', '1.2.3.4,4,33\n2001:db8::1,6,33\n'),
            ('dns', 'domain', 'wanted.example,0,33\n'),
        ):
            with self.subTest(kind=kind):
                item = {'pk': 'DL#', 'sk': 'DL#test', 'fname': 'test', 'id': 33, 'kind': kind, 'link': 'https://feed.example', 'column': column}
                resources = Mock()
                uploads = []

                def fetch(link, headers, path):
                    Path(path).write_text(csv_data)

                def upload(path, bucket, name, **kwargs):
                    uploads.append(Path(path).read_text())

                resources.meta.client.upload_file.side_effect = upload
                with patch.dict(os.environ, {'GITHUB_URL': 'https://github.com/jblukach/osint', 'DYNAMODB_TABLE': 'source', 'S3_DOMAINS_BUCKET': 'domains', 'S3_ADDRESSES_BUCKET': 'addresses'}):
                    with patch.object(download.boto3, 'resource', return_value=resources), patch.object(download, 'download', side_effect=fetch):
                        download.handler({'Records': [{'body': json.dumps(item)}]}, None)
                self.assertEqual(uploads, [expected])

    def test_csv_missing_or_duplicate_column_pauses_without_upload(self):
        item = {'pk': 'DL#', 'sk': 'DL#test', 'fname': 'test', 'id': 33, 'kind': 'dns', 'link': 'https://feed.example', 'column': 'domain'}
        for content in ('ip,observed_host\n1.2.3.4,other.example\n', 'domain,domain\none.example,two.example\n'):
            with self.subTest(content=content):
                resources = Mock()

                def fetch(link, headers, path):
                    Path(path).write_text(content)

                with patch.dict(os.environ, {'GITHUB_URL': 'https://github.com/jblukach/osint', 'DYNAMODB_TABLE': 'source', 'S3_DOMAINS_BUCKET': 'domains'}):
                    with patch.object(download.boto3, 'resource', return_value=resources), patch.object(download, 'download', side_effect=fetch):
                        with self.assertLogs(level='WARNING') as logs:
                            download.handler({'Records': [{'body': json.dumps(item)}]}, None)
                self.assertIn('missing or duplicate CSV column', logs.output[0])
                resources.meta.client.upload_file.assert_not_called()
                self.assertEqual(resources.Table.return_value.update_item.call_args.kwargs['ExpressionAttributeValues'][':run'], datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d'))

    def test_adblock_handler_skips_exceptions_and_wildcards(self):
        item = {'pk': 'DL#', 'sk': 'DL#test', 'fname': 'test', 'id': 33, 'kind': 'dns', 'link': 'https://feed.example', 'format': 'adblock'}
        resources = Mock()
        uploads = []

        def fetch(link, headers, path):
            Path(path).write_text('! comment\n||Example.COM^\n@@||allowed.example^\n||*.wild.example^\n')

        def upload(path, bucket, name, **kwargs):
            uploads.append(Path(path).read_text())

        resources.meta.client.upload_file.side_effect = upload
        with patch.dict(os.environ, {'GITHUB_URL': 'https://github.com/jblukach/osint', 'DYNAMODB_TABLE': 'source', 'S3_DOMAINS_BUCKET': 'domains'}):
            with patch.object(download.boto3, 'resource', return_value=resources), patch.object(download, 'download', side_effect=fetch):
                with self.assertLogs(level='WARNING'):
                    download.handler({'Records': [{'body': json.dumps(item)}]}, None)
        self.assertEqual(uploads, ['example.com,0,33\n'])

    def test_handler_routes_deduplicates_and_summarizes(self):
        item = {'pk': 'DL#', 'sk': 'DL#test', 'fname': 'test', 'id': 33, 'kind': 'dns', 'run': 'yes', 'link': 'https://feed.example'}
        resources = {'dynamodb': Mock(), 's3': Mock()}
        uploads = []

        def fetch(link, headers, path):
            with open(path, 'w') as stream:
                stream.write('\ufeff  # comment\n! comment\n0.0.0.0 Example.COM # inline\nhttps://example.com/path\n*.Other.COM\ninvalid\n127.0.0.1\n')

        def upload(path, bucket, name, **kwargs):
            with open(path) as stream:
                uploads.append((bucket, name, stream.read()))

        resources['s3'].meta.client.upload_file.side_effect = upload
        with patch.dict(os.environ, {'GITHUB_URL': 'https://github.com/jblukach/osint', 'DYNAMODB_TABLE': 'source', 'S3_DOMAINS_BUCKET': 'domains'}):
            with patch.object(download.boto3, 'resource', side_effect=lambda name: resources[name]), patch.object(download, 'download', side_effect=fetch):
                with self.assertLogs(level='WARNING') as logs:
                    download.handler({'Records': [{'body': json.dumps(item)}]}, None)
        self.assertEqual(uploads, [('domains', 'test.csv', 'example.com,0,33\nother.com,0,33\n')])
        self.assertEqual(len(logs.output), 1)
        self.assertIn('FORMAT DL#test 2 skipped, first: invalid', logs.output[0])
        values = resources['dynamodb'].Table.return_value.update_item.call_args.kwargs['ExpressionAttributeValues']
        self.assertEqual((values[':count'], values[':skipped']), (2, 2))

    def test_empty_result_does_not_upload(self):
        item = {'pk': 'DL#', 'sk': 'DL#test', 'fname': 'test', 'id': 33, 'kind': 'dns', 'link': 'https://feed.example'}
        resources = Mock()

        def fetch(link, headers, path):
            with open(path, 'w') as stream:
                stream.write('invalid\n')

        with patch.dict(os.environ, {'GITHUB_URL': 'https://github.com/jblukach/osint', 'DYNAMODB_TABLE': 'source', 'S3_DOMAINS_BUCKET': 'domains'}):
            with patch.object(download.boto3, 'resource', return_value=resources), patch.object(download, 'download', side_effect=fetch):
                with self.assertLogs(level='WARNING') as logs:
                    result = download.handler({'Records': [{'body': json.dumps(item)}]}, None)
        self.assertEqual(result['statusCode'], 200)
        self.assertIn('FORMAT DL#test no valid indicators; upload cancelled', logs.output[-1])
        self.assertTrue(all(record.levelno == download.logging.WARNING for record in logs.records))
        resources.meta.client.upload_file.assert_not_called()
        updates = resources.Table.return_value.update_item.call_args_list
        self.assertEqual(len(updates), 2)
        self.assertEqual(updates[0].kwargs['ExpressionAttributeValues'][':result'], 'in_progress')
        result = updates[1].kwargs['ExpressionAttributeValues']
        self.assertEqual(result[':run'], datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d'))
        self.assertEqual(result[':error'], 'no valid indicators')
        self.assertNotIn(':count', result)

    def test_http_status_errors_are_reported(self):
        response = Mock(status=503, headers={'Server': 'LiteSpeed', 'Retry-After': '60', 'Set-Cookie': 'secret'})
        response.read.return_value = b'Service unavailable'
        with patch.object(download.http, 'request', return_value=response):
            with self.assertLogs(level='WARNING') as logs:
                with self.assertRaisesRegex(download.urllib3.exceptions.HTTPError, 'HTTP Status Code: 503'):
                    download.download('https://feed.example', {}, 'unused')
        self.assertIn('LiteSpeed', logs.output[0])
        self.assertIn('Retry-After', logs.output[0])
        self.assertIn('Service unavailable', logs.output[1])
        self.assertNotIn('secret', ''.join(logs.output))
        response.read.assert_called_once_with(2048)
        response.release_conn.assert_called_once()

    def test_http_error_body_timeout_preserves_status(self):
        response = Mock(status=503, headers={})
        response.read.side_effect = download.urllib3.exceptions.ReadTimeoutError(None, None, 'timed out')
        with patch.object(download.http, 'request', return_value=response):
            with self.assertLogs(level='WARNING') as logs:
                with self.assertRaisesRegex(download.urllib3.exceptions.HTTPError, 'HTTP Status Code: 503'):
                    download.download('https://feed.example', {}, 'unused')
        self.assertIn('Unable to read HTTP error body', logs.output[1])
        response.release_conn.assert_called_once()

    def test_downloads_direct_release_url(self):
        link = 'https://github.com/example/feed/releases/latest/download/feed.txt'
        response = Mock(status=200)
        response.stream.return_value = [b'example.com\n']
        headers = {'User-Agent': 'OSINT'}
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / 'feed'
            with patch.object(download.http, 'request', return_value=response) as request:
                download.download(link, headers, path)
            self.assertEqual(path.read_bytes(), b'example.com\n')
        request.assert_called_once()
        self.assertEqual(request.call_args.args, ('GET', link))
        self.assertEqual(request.call_args.kwargs['headers'], headers)
        response.release_conn.assert_called_once()

    def test_fetch_failures_pause_skip_and_clean_partial_download(self):
        item = {'pk': 'DL#', 'sk': 'DL#test', 'fname': 'test', 'id': 33, 'kind': 'dns', 'link': 'https://feed.example'}
        for error, expected in (
            (download.urllib3.exceptions.HTTPError('HTTP Status Code: 503'), 'HTTP 503'),
            (download.urllib3.exceptions.ReadTimeoutError(None, item['link'], 'timed out'), 'timeout'),
            (download.urllib3.exceptions.MaxRetryError(None, item['link'], download.urllib3.exceptions.ConnectTimeoutError('timed out')), 'timeout'),
        ):
            with self.subTest(error=str(error)):
                resources = Mock()
                paths = []

                def fetch(link, headers, path):
                    paths.append(Path(path))
                    paths[-1].write_text('partial download')
                    raise error

                with patch.dict(os.environ, {'GITHUB_URL': 'https://github.com/jblukach/osint', 'DYNAMODB_TABLE': 'source', 'S3_DOMAINS_BUCKET': 'domains'}):
                    with patch.object(download.boto3, 'resource', return_value=resources), patch.object(download, 'download', side_effect=fetch):
                        with self.assertLogs(level='WARNING') as logs:
                            result = download.handler({'Records': [{'body': json.dumps(item)}]}, None)
                self.assertEqual(result['statusCode'], 200)
                self.assertIn('Download Failed: DL#test', logs.output[0])
                updates = resources.Table.return_value.update_item.call_args_list
                self.assertEqual(len(updates), 2)
                self.assertEqual(updates[0].kwargs['ExpressionAttributeValues'][':result'], 'in_progress')
                result = updates[1].kwargs['ExpressionAttributeValues']
                self.assertEqual(result[':run'], datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d'))
                self.assertEqual((result[':result'], result[':error']), ('error', expected))
                self.assertNotIn(':count', result)
                self.assertEqual(result[':attempt'], updates[0].kwargs['ExpressionAttributeValues'][':attempt'])
                resources.meta.client.upload_file.assert_not_called()
                self.assertFalse(paths[0].parent.exists())

    def test_failed_feed_does_not_stop_remaining_records(self):
        failed = {'pk': 'DL#', 'sk': 'DL#failed', 'fname': 'failed', 'id': 1, 'kind': 'dns', 'link': 'https://failed.example'}
        good = {'pk': 'DL#', 'sk': 'DL#good', 'fname': 'good', 'id': 2, 'kind': 'dns', 'link': 'https://good.example'}
        for failure in ('http', 'empty'):
            with self.subTest(failure=failure):
                resources = Mock()

                def fetch(link, headers, path):
                    if link == failed['link']:
                        if failure == 'http':
                            raise download.urllib3.exceptions.HTTPError('HTTP Status Code: 503')
                        Path(path).write_text('# Feed discontinued\n\n')
                    else:
                        Path(path).write_text('example.com\n')

                with patch.dict(os.environ, {'GITHUB_URL': 'https://github.com/jblukach/osint', 'DYNAMODB_TABLE': 'source', 'S3_DOMAINS_BUCKET': 'domains'}):
                    with patch.object(download.boto3, 'resource', return_value=resources), patch.object(download, 'download', side_effect=fetch):
                        with self.assertLogs(level='WARNING'):
                            download.handler({'Records': [{'body': json.dumps(failed)}, {'body': json.dumps(good)}]}, None)
                resources.meta.client.upload_file.assert_called_once()
                self.assertEqual(resources.meta.client.upload_file.call_args.args[2], 'good.csv')
                self.assertEqual(resources.Table.return_value.update_item.call_count, 4)

    def test_pause_failure_is_not_skipped(self):
        item = {'pk': 'DL#', 'sk': 'DL#test', 'fname': 'test', 'id': 33, 'kind': 'dns', 'link': 'https://feed.example'}
        resources = Mock()
        resources.Table.return_value.update_item.side_effect = [None, RuntimeError('database unavailable')]
        with patch.dict(os.environ, {'GITHUB_URL': 'https://github.com/jblukach/osint', 'DYNAMODB_TABLE': 'source', 'S3_DOMAINS_BUCKET': 'domains'}):
            with patch.object(download.boto3, 'resource', return_value=resources), patch.object(download, 'download', side_effect=download.urllib3.exceptions.HTTPError('503')):
                with self.assertLogs(level='WARNING'), self.assertRaisesRegex(RuntimeError, 'database unavailable'):
                    download.handler({'Records': [{'body': json.dumps(item)}]}, None)

    def test_unexpected_fetch_error_is_not_skipped(self):
        item = {'pk': 'DL#', 'sk': 'DL#test', 'fname': 'test', 'id': 33, 'kind': 'dns', 'link': 'https://feed.example'}
        resources = Mock()
        with patch.dict(os.environ, {'GITHUB_URL': 'https://github.com/jblukach/osint', 'DYNAMODB_TABLE': 'source', 'S3_DOMAINS_BUCKET': 'domains'}):
            with patch.object(download.boto3, 'resource', return_value=resources), patch.object(download, 'download', side_effect=ValueError('bad data')):
                with self.assertRaisesRegex(ValueError, 'bad data'):
                    download.handler({'Records': [{'body': json.dumps(item)}]}, None)
        resources.Table.return_value.update_item.assert_called_once()
        self.assertEqual(resources.Table.return_value.update_item.call_args.kwargs['ExpressionAttributeValues'][':result'], 'in_progress')

    def test_successful_retry_clears_pause_after_upload(self):
        # A queued retry retains run=yes even after a failure pauses the table item.
        item = {'pk': 'DL#', 'sk': 'DL#test', 'fname': 'test', 'id': 33, 'kind': 'dns', 'run': 'yes', 'link': 'https://feed.example'}
        resources = Mock()

        def fetch(link, headers, path):
            Path(path).write_text('example.com\n')

        def upload(*args, **kwargs):
            resources.Table.return_value.update_item.assert_called_once()

        resources.meta.client.upload_file.side_effect = upload
        with patch.dict(os.environ, {'GITHUB_URL': 'https://github.com/jblukach/osint', 'DYNAMODB_TABLE': 'source', 'S3_DOMAINS_BUCKET': 'domains'}):
            with patch.object(download.boto3, 'resource', return_value=resources), patch.object(download, 'download', side_effect=fetch):
                result = download.handler({'Records': [{'body': json.dumps(item)}]}, None)
        self.assertEqual(result['statusCode'], 200)
        resources.meta.client.upload_file.assert_called_once()
        updates = resources.Table.return_value.update_item.call_args_list
        self.assertEqual(len(updates), 2)
        start = updates[0].kwargs['ExpressionAttributeValues']
        result = updates[1].kwargs['ExpressionAttributeValues']
        self.assertEqual((result[':run'], result[':result'], result[':count'], result[':skipped']), ('yes', 'success', 1, 0))
        self.assertEqual(start[':attempt'], result[':attempt'])
        self.assertGreaterEqual(datetime.datetime.fromisoformat(result[':success']), datetime.datetime.fromisoformat(start[':attempt']))

    def test_out_of_order_result_does_not_replace_newer_attempt(self):
        table = Mock()
        table.update_item.side_effect = download.ClientError(
            {'Error': {'Code': 'ConditionalCheckFailedException', 'Message': 'newer attempt'}}, 'UpdateItem'
        )
        with self.assertLogs(level='WARNING') as logs:
            download.finish_attempt(table, {'pk': 'DL#', 'sk': 'DL#test'}, 'old-attempt', 'yes', count=1, skipped=0)
        self.assertIn('Ignoring out-of-order result', logs.output[0])
        self.assertEqual(table.update_item.call_args.kwargs['ConditionExpression'], '#attempt = :attempt')

    def test_database_errors_on_completion_are_not_suppressed(self):
        table = Mock()
        table.update_item.side_effect = download.ClientError(
            {'Error': {'Code': 'AccessDeniedException', 'Message': 'denied'}}, 'UpdateItem'
        )
        with self.assertRaises(download.ClientError):
            download.finish_attempt(table, {'pk': 'DL#', 'sk': 'DL#test'}, 'attempt', 'yes', count=1, skipped=0)


if __name__ == '__main__':
    unittest.main()
