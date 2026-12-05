"""Business workspace commands issued by an authenticated Account Management session."""
from datetime import date, datetime
import re
from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb

from .management import ManagementError


class BusinessCommandError(ManagementError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def invalid(message):
    raise BusinessCommandError(422, message)


def identifier(value):
    try:
        if isinstance(value, str) and str(UUID(value)) == value:
            return value
    except ValueError:
        pass
    invalid('Use the business, scope or action reference shown in the workspace.')


def text(value, maximum):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum or value.strip() != value:
        invalid('Enter a value within the displayed field limits.')
    return value


def fields(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() <= set(required) | set(optional):
        invalid('The business action contains missing or unexpected fields.')


def username(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-z][a-z0-9]{2,27}', value):
        invalid('Enter the registered person’s WebOS username.')


def validate_change(change):
    if not isinstance(change, dict):
        invalid('Choose a business action.')
    action = change.get('action')
    duties = ('manage', 'work', 'bookkeep', 'pay', 'review')
    if action == 'create':
        fields(change, ('action', 'name'), ('client',))
        text(change['name'], 120)
        if 'client' in change:
            username(change['client'])
    elif action == 'branch':
        fields(change, ('action', 'name'))
        text(change['name'], 120)
    elif action == 'invite':
        kind = change.get('kind')
        extra = ('scope', 'assignment') if kind == 'appointment' else ('assignment',) if kind == 'affiliation' else ()
        fields(change, ('action', 'recipient', 'kind', *extra), ('handoverDelivery',) if kind == 'successor' else ())
        username(change['recipient'])
        if 'handoverDelivery' in change:
            identifier(change['handoverDelivery'])
        if kind == 'appointment':
            identifier(change['scope'])
            if change['assignment'] not in duties:
                invalid('Choose an operating duty.')
        elif kind == 'affiliation':
            if change['assignment'] not in ('resident', 'employee', 'customer', 'supplier'):
                invalid('Choose a relationship.')
        elif kind not in ('ownership', 'successor'):
            invalid('Choose the appointment, relationship or ownership to offer.')
    elif action == 'answer':
        fields(change, ('action', 'invitation', 'accept'))
        identifier(change['invitation'])
        if type(change['accept']) is not bool:
            invalid('Accept or decline this invitation.')
    elif action == 'leave':
        fields(change, ('action',))
    elif action == 'end-appointment':
        fields(change, ('action', 'scope', 'assignment', 'person'))
        identifier(change['scope'])
        if change['assignment'] not in duties or not text(change['person'], 64).startswith('user:'):
            invalid('Choose an active appointment.')
        identifier(change['person'][5:])
    elif action == 'end-affiliation':
        fields(change, ('action', 'person', 'relationship', 'since'))
        if change['relationship'] not in ('resident', 'employee', 'customer', 'supplier') or not text(change['person'], 64).startswith('user:'):
            invalid('Choose an active relationship.')
        identifier(change['person'][5:])
        since = text(change['since'], 40)
        if not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})', since):
            invalid('Use the start date shown for this relationship.')
        try:
            datetime.fromisoformat(since)
        except ValueError:
            invalid('Use the start date shown for this relationship.')
    elif action == 'open-book':
        fields(change, ('action', 'currency', 'calendar', 'effective', 'lines', 'payer', 'price', 'funding'), ('sponsorship',))
        if not isinstance(change['currency'], str) or not re.fullmatch('[A-Z]{3}', change['currency']):
            invalid('Enter a three-letter home currency code.')
        text(change['calendar'], 80)
        try:
            if not isinstance(change['effective'], str) or date.fromisoformat(change['effective']).isoformat() != change['effective']:
                raise ValueError
        except ValueError:
            invalid('Enter the effective date as YYYY-MM-DD.')
        if change['price'] != '1' or change['funding'] not in ('trial', 'regular'):
            invalid('Review the price and available funding wallet.')
        text(change['payer'], 64)
        if 'sponsorship' in change:
            identifier(change['sponsorship'])
        lines = change['lines']
        if not isinstance(lines, list) or not 2 <= len(lines) <= 100:
            invalid('Enter between two and one hundred opening accounts.')
        for line in lines:
            fields(line, ('account', 'amount'))
            text(line['account'], 120)
            if not isinstance(line['amount'], str) or not re.fullmatch(r'-?[0-9]{1,16}([.][0-9]{1,6})?', line['amount']):
                invalid('Enter signed decimal balances with up to six places.')
    else:
        invalid('Choose a supported business action.')


def dispatch(db, principal, req):
    op = req.get('operation')
    expected = {
        'business-catalog': (),
        'business-detail': ('business',),
        'business-select': ('business',),
        'business-opening-quote': ('business', 'payer'),
        'business-change': ('business', 'reference', 'change'),
    }
    if op not in expected:
        invalid('Choose a supported business action.')
    fields(req, ('resource', 'operation', *expected[op]))
    if req['resource'] != 'account-management':
        invalid('Use Account Management for business workspace commands.')
    actor, sid = principal.sub, principal.sid
    business = req.get('business')
    if business is not None or op not in ('business-catalog', 'business-select'):
        identifier(business)
    try:
        if op == 'business-catalog':
            return db.execute('SELECT webos_business.catalog(?,?)', (actor, sid)).fetchone()[0]
        if op == 'business-detail':
            return db.execute('SELECT webos_business.detail(?,?,?)', (actor, sid, business)).fetchone()[0]
        if op == 'business-select':
            db.execute('SELECT webos_business.select_context(?,?,?)', (actor, sid, business))
            return {'active': business}
        if op == 'business-opening-quote':
            payer = text(req['payer'], 64)
            if payer.startswith('sponsor:'):
                identifier(payer.removeprefix('sponsor:'))
            return db.execute('SELECT webos_business.opening_quote(?,?,?,?)', (actor, sid, business, payer)).fetchone()[0]
        ref = identifier(req['reference'])
        validate_change(req['change'])
        if 'handoverDelivery' in req['change'] and not db.execute(
                "SELECT to_regclass('webos_business.succession_packet') IS NOT NULL").fetchone()[0]:
            raise BusinessCommandError(409, 'Records handovers are unavailable for this workspace.')
        command = 'SELECT webos_business.change(?,?,?,?,?)'
        if req['change']['action'] == 'end-affiliation':
            command = 'SELECT webos_business.end_affiliation(?,?,?,?,?)'
        return db.execute(command, (actor, sid, business, ref, Jsonb(req['change']))).fetchone()[0]
    except psycopg.Error as error:
        if error.sqlstate in ('WB409', 'WB422'):
            raise BusinessCommandError(409 if error.sqlstate == 'WB409' else 422, error.diag.message_primary) from None
        if error.sqlstate == '42501':
            raise BusinessCommandError(403, 'Your account has no authority for this business action.') from None
        if error.sqlstate in ('23505', '23503'):
            raise BusinessCommandError(409, 'This workspace or assignment changed. Reopen it and check the current details.') from None
        if error.sqlstate in ('23514', '23502', '22003'):
            raise BusinessCommandError(422, 'Check the business details, dates and opening balances.') from None
        raise


def dispatch_sponsorship(db, principal, req):
    actor, sid = principal.sub, principal.sid
    if req['operation'] == 'sponsorship-list':
        fields(req, ('resource', 'operation'))
        return db.execute('SELECT webos_business.sponsorships(?,?)', (actor, sid)).fetchone()[0]

    fields(req, ('resource', 'operation', 'reference', 'change'))
    ref, change = identifier(req['reference']), req['change']
    if not isinstance(change, dict):
        invalid('Choose a sponsorship action.')
    action = change.get('action')
    if action == 'offer':
        fields(change, ('action', 'beneficiary', 'cap', 'expiresAt', 'renewal'), ('payerBusiness', 'openingBusiness'))
        username(change['beneficiary'])
        if type(change['renewal']) is not bool:
            invalid('Choose which services the sponsor will cover.')
        for key in ('payerBusiness', 'openingBusiness'):
            if key in change:
                identifier(change[key])
        cap = change['cap']
        if not isinstance(cap, str) or not re.fullmatch(r'[1-9][0-9]{0,18}', cap) or int(cap) > 9_000_000_000_000_000_000:
            invalid('Enter a whole CC cap greater than zero.')
        instant = change['expiresAt']
        try:
            if not isinstance(instant, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z', instant):
                raise ValueError
            datetime.fromisoformat(instant[:-1] + '+00:00')
        except ValueError:
            invalid('Choose a valid expiration date and time.')
    elif action in ('accept', 'select', 'end'):
        fields(change, ('action', 'agreement'))
        identifier(change['agreement'])
    elif action == 'self-pay':
        fields(change, ('action',))
    else:
        invalid('Choose a supported sponsorship action.')
    try:
        return db.execute('SELECT webos_business.change_sponsorship(?,?,?,?)', (actor, sid, ref, Jsonb(change))).fetchone()[0]
    except psycopg.Error as error:
        status = {'WB409': 409, '23505': 409, 'WB422': 422, '42501': 403}.get(error.sqlstate)
        if status is not None:
            message = 'This sponsorship reference is already in use.' if error.sqlstate == '23505' else error.diag.message_primary
            raise BusinessCommandError(status, message) from None
        raise
