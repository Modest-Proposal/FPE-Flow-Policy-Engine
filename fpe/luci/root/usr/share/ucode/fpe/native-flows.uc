// SPDX-License-Identifier: Apache-2.0
'use strict';

import * as socket from 'socket';

function validToken(token) {
    return type(token) == 'string' && length(token) <= 53 &&
        match(token, /^[0-9a-f]{32}-[0-9]{1,20}$/);
}

function exchange(path, command) {
    // ucode accepts a numeric type but does not export Linux SOCK_SEQPACKET.
    const seqpacket = 5;
    const conn = socket.create(socket.AF_UNIX, seqpacket | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC);
    if (!conn)
        return { state: 'unavailable' };
    if (!conn.connect(path) || conn.send(command, socket.MSG_NOSIGNAL) != length(command)) {
        conn.close();
        return { state: 'unavailable' };
    }
    const ready = socket.poll(600, [conn, socket.POLLIN]);
    const body = ready?.[0]?.[1] ? conn.recv(65537) : null;
    conn.close();
    if (!ready?.[0]?.[1])
        return { state: 'timeout' };
    if (!body || length(body) > 65536)
        return { state: 'unavailable' };
    try {
        const response = json(body);
        if (response?.version != 1)
            return { state: 'invalid_reply' };
        return { state: 'ready', response };
    } catch (e) {
        return { state: 'invalid_reply' };
    }
}

export function nativePage(path, token, feed, projection) {
    if (token != '' && !validToken(token))
        return { state: 'stale_cursor' };
    const start = (projection ? 'project' : 'list') + (feed == 'recent' ? '_recent' : '');
    const reply = exchange(path, token == '' ? start : 'next ' + token);
    if (reply.state != 'ready')
        return reply;
    const page = reply.response;
    if (page.error)
        return { state: index(['stale_cursor', 'disabled'], page.error) >= 0 ? page.error :
            page.error == 'bad_request' ? 'unsupported' : 'unavailable' };
    if ((projection ? page.projection != 1 : page.projection != null) ||
        type(page.flows) != 'array' || length(page.flows) > (projection ? 64 : 16) ||
        type(page.device) != 'string' || index(['lan', 'wan'], page.capture_side) < 0 ||
        type(page.instance) != 'string' || !match(page.instance, /^[0-9a-f]{32}$/) ||
        (page.cursor != null && !validToken(page.cursor)))
        return { state: 'invalid_reply' };
    return { state: 'ready', page };
};

function validAddress(address) {
    return type(address) == 'string' && length(address) > 0 && length(address) <= 45 &&
        !match(address, /[^0-9a-fA-F:.]/);
}

function validNumber(value, max) {
    return type(value) == 'int' && value >= 0 && value <= max;
}

export function nativeDetail(path, key, feed) {
    if (type(key) != 'object' || type(key.instance) != 'string' || length(key.instance) != 32 ||
        match(key.instance, /[^0-9a-f]/) ||
        type(key.id) != 'string' || length(key.id) > 22 || match(key.id, /[^0-9:]/) ||
        !match(key.id, /^([0-7]:)?[1-9][0-9]{0,19}$/) ||
        !validAddress(key.source_ip) || !validAddress(key.destination_ip) ||
        !validNumber(key.source_port, 65535) || !validNumber(key.destination_port, 65535) ||
        (key.ip_protocol !== 6 && key.ip_protocol !== 17) ||
        (key.vlan != null && !validNumber(key.vlan, 4095)))
        return { state: 'invalid_selection' };

    const command = feed == 'recent' ? 'get_recent' : 'get';
    const reply = exchange(path, join(' ', [command, key.instance, key.id, key.source_ip, key.destination_ip,
        key.source_port, key.destination_port, key.ip_protocol, key.vlan ?? '-']));
    if (reply.state != 'ready')
        return reply;
    const detail = reply.response;
    if (detail.error)
        return { state: index(['flow_gone', 'stale_instance', 'disabled'], detail.error) >= 0 ? detail.error :
            detail.error == 'bad_request' ? 'unsupported' : 'unavailable' };
    if (detail.instance != key.instance || type(detail.flow) != 'object' || detail.flow.id !== key.id)
        return { state: 'invalid_reply' };
    return { state: 'ready', flow: detail.flow };
};
