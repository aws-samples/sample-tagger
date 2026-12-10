import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError, OperationNotPageableError


def get_service_types(account_id, region, service, service_type):
    """
    AWS SNS resources that support tagging.
    Based on: https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/sns/client/tag_resource.html

    SNS supports tagging for:
    - Topic (SNS topics for pub/sub messaging)
    """

    resource_configs = {
        'Topic': {
            'method': 'list_topics',
            'key': 'Topics',
            'id_field': 'TopicArn',
            'name_field': None,  # Will extract from ARN
            'date_field': None,  # Not available in list_topics
            'nested': False,
            'arn_format': None  # ARN is provided directly
        }
    }

    return resource_configs


def discovery(self, session, account_id, region, service, service_type, logger):
    """
    Discover SNS topics and their tags.

    1. ListTopics (100 per page) to get every topic.
    2. tag:GetResources (100 per page) to load all tags in bulk, instead of one
       sns:ListTagsForResource per topic (hard quota 10 TPS). Topics absent from the
       response have no tags. The Tagging API is eventually consistent.
    3. If GetResources fails (e.g. AccessDenied), fall back to per-topic ListTagsForResource.
    """

    status = "success"
    error_message = ""
    resources = []

    try:

        service_types_list = get_service_types(account_id, region, service, service_type)
        if service_type not in service_types_list:
            raise ValueError(f"Unsupported service type: {service_type}")

        config = service_types_list[service_type]

        # SNS is regional
        client = session.client('sns', region_name=region)

        if not hasattr(client, config['method']):
            raise ValueError(f"Method {config['method']} not available for sns client")

        method = getattr(client, config['method'])
        params = {}

        # Handle pagination
        try:
            paginator = client.get_paginator(config['method'])
            page_iterator = paginator.paginate(**params)
        except OperationNotPageableError:
            response = method(**params)
            page_iterator = [response]

        # Step 1: collect all topics
        items = []
        for page in page_iterator:
            items.extend(page[config['key']])

        # Step 2: bulk-load tags {topic_arn: {key: value}}; None means fall back to per-topic
        bulk_tags = {}
        if items:
            try:
                rgta = session.client('resourcegroupstaggingapi', region_name=region)
                for page in rgta.get_paginator('get_resources').paginate(ResourceTypeFilters=['sns:topic']):
                    for mapping in page.get('ResourceTagMappingList', []):
                        bulk_tags[mapping['ResourceARN']] = {t['Key']: t['Value'] for t in mapping.get('Tags', [])}
            except Exception as e:
                logger.warning(f"tag:GetResources failed for sns in {region}, falling back to per-topic ListTagsForResource: {e}")
                bulk_tags = None

        # Step 3: build resources
        for item in items:
            topic_arn = item[config['id_field']]

            # Extract topic name from ARN
            topic_name = topic_arn.split(':')[-1] if ':' in topic_arn else topic_arn

            if bulk_tags is not None:
                resource_tags = bulk_tags.get(topic_arn, {})
            else:
                resource_tags = {}
                try:
                    tags_response = client.list_tags_for_resource(ResourceArn=topic_arn)
                    resource_tags = {tag['Key']: tag['Value'] for tag in tags_response.get('Tags', [])}
                except Exception as tag_error:
                    logger.warning(f"Could not retrieve tags for {topic_name}: {tag_error}")

            resources.append({
                "account_id": account_id,
                "region": region,
                "service": service,
                "resource_type": service_type,
                "resource_id": topic_name,
                "name": topic_name,
                "creation_date": None,  # SNS ListTopics does not return a creation date
                "tags": resource_tags,
                "tags_number": len(resource_tags),
                "metadata": item,
                "arn": topic_arn
            })

        logger.info(f'Discovery completed for {service}:{service_type}. Found {len(resources)} {service_type.lower()}s')

    except Exception as e:
        status = "error"
        error_message = str(e)
        logger.error(f"Error in discover function: {error_message}")

    return f'{service}:{service_type}', status, error_message, resources


####----| Tagging method
def tagging(account_id, region, service, client, resources, tags_string, tags_action, logger):
    """
    Add (tags_action=1) or remove (tags_action=2) tags on SNS topics.

    SNS TagResource / UntagResource have a hard quota of 10 TPS per account/region, so calls
    run in parallel behind a shared rate limiter kept below that quota, with an extra retry
    on throttling (the quota is shared with any other caller in the account/region).

    `client` is the SNS client created by AWSResourceTagger for the target account/region
    (child-role credentials). It must be used as-is: creating a new boto3.Session here would
    silently fall back to the local account's credentials.
    """
    max_workers = 5
    max_tps = 8
    throttle_retries = 6  # on top of botocore's own retries; backoff 1..16s + jitter
    throttling_codes = {'Throttling', 'ThrottlingException', 'ThrottledException', 'TooManyRequestsException'}

    logger.info(f'Tagging # Account : {account_id}, Region : {region}, Service : {service}, Resources : {len(resources)}')

    if tags_action not in (1, 2):
        raise ValueError(f"Unsupported tags_action: {tags_action} (expected 1=add, 2=remove)")

    tags = parse_tags(tags_string)
    sns_tags = [{'Key': t['Key'], 'Value': t['Value']} for t in tags]
    tag_keys = [t['Key'] for t in tags]

    def result(resource, status, error=""):
        return {
            'account_id': account_id,
            'region': region,
            'service': service,
            'identifier': resource.identifier,
            'arn': resource.arn,
            'status': status,
            'error': error
        }

    if not tags:
        return [result(r, 'error', 'No valid tags provided') for r in resources]

    # Shared rate limiter: each call reserves the next slot, spaced 1/max_tps seconds apart
    limiter_lock = threading.Lock()
    next_slot = [time.monotonic()]

    def wait_for_slot():
        with limiter_lock:
            now = time.monotonic()
            slot = max(now, next_slot[0])
            next_slot[0] = slot + 1.0 / max_tps
        if slot > now:
            time.sleep(slot - now)

    def tag_one(resource):
        for attempt in range(throttle_retries + 1):
            try:
                wait_for_slot()
                if tags_action == 1:
                    client.tag_resource(ResourceArn=resource.arn, Tags=sns_tags)
                else:
                    client.untag_resource(ResourceArn=resource.arn, TagKeys=tag_keys)
                return result(resource, 'success')
            except ClientError as e:
                if e.response.get('Error', {}).get('Code') in throttling_codes and attempt < throttle_retries:
                    time.sleep(min(2 ** attempt, 16) * (0.5 + random.random()))
                    continue
                logger.error(f"Error processing {service} resource {resource.identifier}: {str(e)}")
                return result(resource, 'error', str(e))
            except Exception as e:
                logger.error(f"Error processing {service} resource {resource.identifier}: {str(e)}")
                return result(resource, 'error', str(e))

    # botocore clients are thread-safe; the pool reuses the single client passed in
    with ThreadPoolExecutor(max_workers=min(max_workers, max(len(resources), 1))) as executor:
        results = list(executor.map(tag_one, resources))

    ok = sum(1 for r in results if r['status'] == 'success')
    logger.info(f'Tagging completed # {service} {account_id}/{region}: {ok} success, {len(results) - ok} errors')
    return results


def parse_tags(tags_string):
    """Parse tags from string format to list of dictionaries"""
    tags = []
    if tags_string:
        for tag_pair in tags_string.split(','):
            if ':' in tag_pair:
                key, value = tag_pair.split(':', 1)
                tags.append({'Key': key.strip(), 'Value': value.strip()})
    return tags
