import datetime
import json
import os
import unittest
from unittest.mock import Mock, patch

from list import list as source_list


class ListTests(unittest.TestCase):
    def test_optional_source_parsing_settings_are_queued(self):
        item = {
            'pk': 'DL#', 'sk': 'DL#test', 'id': '1', 'fname': 'test',
            'link': 'https://feed.example', 'attrib': 'example', 'kind': 'dns',
            'run': 'yes', 'column': 'domain', 'format': 'adblock'
        }
        table = Mock()
        table.query.return_value = {'Items': [item]}
        sqs = Mock()
        with patch.dict(os.environ, {'DYNAMODB_TABLE': 'source', 'SQS_QUEUE_URL': 'queue'}):
            with patch.object(source_list.boto3, 'resource') as resource, patch.object(source_list.boto3, 'client', return_value=sqs):
                resource.return_value.Table.return_value = table
                source_list.handler({}, None)

        message = json.loads(sqs.send_message.call_args.kwargs['MessageBody'])
        self.assertEqual(message['column'], 'domain')
        self.assertEqual(message['format'], 'adblock')

    def test_failed_sources_wait_until_next_day(self):
        today = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')
        yesterday = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)).strftime('%Y-%m-%d')
        base = {'pk': 'DL#', 'id': '1', 'fname': 'test', 'link': 'https://feed.example', 'attrib': 'example', 'kind': 'ip'}
        items = [
            dict(base, sk='DL#previously_opted_in', run=today, retry_hourly=True),
            dict(base, sk='DL#default', run=today),
            dict(base, sk='DL#disabled', run='no', retry_hourly=True),
            dict(base, sk='DL#previous', run=yesterday),
            dict(base, sk='DL#enabled', run='yes'),
        ]
        table = Mock()
        table.query.return_value = {'Items': items}
        sqs = Mock()
        with patch.dict(os.environ, {'DYNAMODB_TABLE': 'source', 'SQS_QUEUE_URL': 'queue'}):
            with patch.object(source_list.boto3, 'resource') as resource, patch.object(source_list.boto3, 'client', return_value=sqs):
                resource.return_value.Table.return_value = table
                source_list.handler({}, None)

        queued = [json.loads(call.kwargs['MessageBody'])['sk'] for call in sqs.send_message.call_args_list]
        self.assertEqual(queued, ['DL#previous', 'DL#enabled'])


if __name__ == '__main__':
    unittest.main()
