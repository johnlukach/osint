import boto3
import csv
import datetime
import ipaddress
import json
import logging
import os
import re
import tempfile
import urllib3
from botocore.exceptions import ClientError
from urllib.parse import urlsplit

logger = logging.getLogger()
logger.setLevel(logging.INFO)

http = urllib3.PoolManager()


def parse_ip(line):
    # First single IP found in a plain, CSV, TSV, or semicolon delimited line, CIDR ranges are skipped
    for token in re.split(r'[\s,;|"\']+', line):
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if network.num_addresses == 1:
            return network.network_address
        return None
    return None


def parse_dns(line):
    for field in next(csv.reader([line])):
        for token in re.split(r'[\s;]+', field):
            if not token:
                continue
            is_url = '://' in token
            if is_url:
                try:
                    url = urlsplit(token)
                    if url.scheme.lower() not in ('http', 'https'):
                        return None
                    domain = url.hostname
                except ValueError:
                    return None
                if not domain:
                    return None
            else:
                domain = token.removeprefix('*.')
            try:
                domain = domain.rstrip('.').encode('idna').decode('ascii').lower()
            except UnicodeError:
                continue
            try:
                ipaddress.ip_address(domain)
            except ValueError:
                pass
            else:
                if is_url:
                    return None
                continue
            if domain in ('localhost', 'localhost.localdomain') or len(domain) > 253:
                continue
            labels = domain.split('.')
            if len(labels) < 2 or not re.fullmatch(r'[a-z][a-z0-9-]*', labels[-1]):
                continue
            if all(re.fullmatch(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?', label) for label in labels):
                return domain
    return None


def parse_adblock(line):
    match = re.fullmatch(r'\|\|([a-zA-Z0-9._-]+)\^', line)
    return parse_dns(match.group(1)) if match else None


def download(link, headers, fpath):
    response = http.request('GET', link, headers=headers, timeout=urllib3.Timeout(connect=10, read=120), preload_content=False)

    try:
        print(f'HTTP Status Code: {response.status}')
        if response.status != 200:
            diagnostic_headers = {
                name: response.headers[name]
                for name in ('Server', 'Content-Type', 'Retry-After', 'CF-Ray', 'X-Request-ID')
                if name in response.headers
            }
            logger.warning('HTTP %s headers: %s', response.status, diagnostic_headers)
            try:
                body = response.read(2048).decode('utf-8', errors='replace')
                logger.warning('HTTP error body (first 2048 bytes): %r', body)
            except urllib3.exceptions.HTTPError as error:
                logger.warning('Unable to read HTTP error body: %s', error)
            raise urllib3.exceptions.HTTPError(f'HTTP Status Code: {response.status}')
        with open(fpath, 'wb') as f:
            for chunk in response.stream(1024 * 1024):
                f.write(chunk)
    finally:
        response.release_conn()


def start_attempt(table, item, attempt):
    table.update_item(
        Key = {
            'pk': item['pk'],
            'sk': item['sk']
        },
        UpdateExpression = 'SET #attempt = :attempt, #result = :result REMOVE #error',
        ExpressionAttributeNames = {
            '#attempt': 'last_attempt',
            '#result': 'last_result',
            '#error': 'last_error'
        },
        ExpressionAttributeValues = {':attempt': attempt, ':result': 'in_progress'}
    )


def finish_attempt(table, item, attempt, run, error=None, count=None, skipped=None):
    names = {
        '#attempt': 'last_attempt',
        '#run': 'run',
        '#result': 'last_result',
        '#error': 'last_error'
    }
    values = {':attempt': attempt, ':run': run}
    if error is None:
        names.update({'#success': 'last_success', '#count': 'downloaded_count', '#skipped': 'skipped_count'})
        values.update({
            ':result': 'success',
            ':success': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            ':count': count,
            ':skipped': skipped
        })
        expression = 'SET #run = :run, #result = :result, #success = :success, #count = :count, #skipped = :skipped REMOVE #error'
    else:
        values.update({':result': 'error', ':error': error})
        expression = 'SET #run = :run, #result = :result, #error = :error'
    try:
        table.update_item(
            Key = {'pk': item['pk'], 'sk': item['sk']},
            UpdateExpression = expression,
            ConditionExpression = '#attempt = :attempt',
            ExpressionAttributeNames = names,
            ExpressionAttributeValues = values
        )
    except ClientError as error:
        if error.response['Error']['Code'] != 'ConditionalCheckFailedException':
            raise
        logger.warning(f'Ignoring out-of-order result for {item["sk"]}')


def download_error(error):
    match = re.fullmatch(r'HTTP Status Code: (\d{3})', str(error))
    if match:
        return f'HTTP {match.group(1)}'
    if isinstance(error, urllib3.exceptions.MaxRetryError):
        error = error.reason
    if isinstance(error, urllib3.exceptions.TimeoutError):
        return 'timeout'
    return 'download error'


def handler(event, context):

    github_url = os.environ['GITHUB_URL']
    headers = {'User-Agent': f'OSINT ({github_url})'}

    table = boto3.resource('dynamodb').Table(os.environ['DYNAMODB_TABLE'])
    s3 = boto3.resource('s3')

    for record in event['Records']:

        item = json.loads(record['body'])
        now = datetime.datetime.now(datetime.timezone.utc)
        attempt = now.isoformat()
        today = now.strftime('%Y-%m-%d')
        start_attempt(table, item, attempt)

        column = item.get('column')
        source_format = item.get('format')
        if (column is not None and (not isinstance(column, str) or not column)
                or source_format is not None and (source_format != 'adblock' or item['kind'] != 'dns' or column is not None)):
            logger.warning(f'FORMAT {item["sk"]} invalid source configuration')
            finish_attempt(table, item, attempt, today, error='invalid source configuration')
            continue

        if item['kind'] == 'ip':
            bucket = os.environ['S3_ADDRESSES_BUCKET']
        else:
            bucket = os.environ['S3_DOMAINS_BUCKET']

        fname = f'{item["fname"]}.csv'

        with tempfile.TemporaryDirectory(dir='/tmp') as tmpdir:

            dpath = os.path.join(tmpdir, 'download')
            fpath = os.path.join(tmpdir, fname)

            try:
                download(item['link'], headers, dpath)
            except urllib3.exceptions.HTTPError as e:
                logger.warning(f'Download Failed: {item["sk"]} {item["link"]} {e}')
                finish_attempt(table, item, attempt, today, error=download_error(e))
                continue

            count = 0
            skipped = 0
            example = None
            seen = set()

            with open(dpath, 'r', encoding='utf-8-sig', errors='replace', newline='') as src, open(fpath, 'w', encoding='utf-8') as dst:
                if column is not None:
                    reader = csv.DictReader(src)
                    if reader.fieldnames is None or reader.fieldnames.count(column) != 1:
                        logger.warning(f'FORMAT {item["sk"]} missing or duplicate CSV column: {column}')
                        finish_attempt(table, item, attempt, today, error='invalid CSV column')
                        continue
                    lines = (row.get(column) or '' for row in reader)
                else:
                    lines = src

                for line in lines:
                    line = line.strip().lstrip('\ufeff')
                    if line.startswith(('#', '!')):
                        continue
                    line = line.split('#', 1)[0].strip()
                    if not line:
                        continue
                    if item['kind'] == 'ip':
                        address = parse_ip(line)
                        if address is None:
                            skipped += 1
                            example = example or line
                            continue
                        dst.write(f'{address},{address.version},{item["id"]}\n')
                    else:
                        domain = parse_adblock(line) if source_format == 'adblock' else parse_dns(line)
                        if domain is None:
                            skipped += 1
                            example = example or line
                            continue
                        if domain in seen:
                            continue
                        seen.add(domain)
                        dst.write(f'{domain},0,{item["id"]}\n')
                    count += 1

            if skipped:
                logger.warning(f'FORMAT {item["sk"]} {skipped} skipped, first: {example}')

            print(f'{count} Indicators: {fname}')

            if count == 0:
                logger.warning(f'FORMAT {item["sk"]} no valid indicators; upload cancelled')
                finish_attempt(table, item, attempt, today, error='no valid indicators')
                continue

            s3.meta.client.upload_file(
                fpath,
                bucket,
                fname,
                ExtraArgs = {
                    'ContentType': 'text/csv'
                }
            )

        finish_attempt(table, item, attempt, 'yes', count=count, skipped=skipped)

    return {
        'statusCode': 200,
        'body': json.dumps('Completed!')
    }
