// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * gsm2xmpp — XMPP component SMS bridge for the GSM gateway.
 * Copyright (C) 2026 gsm2xmpp contributors
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation, either version 3 of the License, or (at your
 * option) any later version.
 */
package com.callagent.gateway.xmpp

/**
 * One element of a parsed stanza: name, namespace, attributes, children and
 * accumulated text — the smallest tree the pull parser can hand the transport
 * without the service re-walking raw bytes.
 *
 * Namespace-aware because OMEMO and pubsub both discriminate on it; matched
 * with [child] when the namespace matters and with [childAnyNs] when a peer
 * sends an element the default-namespace inheritance rules render oddly —
 * both exist in the wild.
 */
class XmlEl(val name: String, val ns: String) {
    val attrs = LinkedHashMap<String, String>()
    val children = ArrayList<XmlEl>()
    val text = StringBuilder()

    fun attr(name: String): String? = attrs[name]

    /** First direct child with this name in this namespace, if any. */
    fun child(name: String, ns: String): XmlEl? =
        children.firstOrNull { it.name == name && it.ns == ns }

    /** First direct child with this name, whatever namespace it carries. */
    fun childAnyNs(name: String): XmlEl? = children.firstOrNull { it.name == name }

    fun childrenOf(name: String): List<XmlEl> = children.filter { it.name == name }

    /** This element's text, trimmed — the form every value the bridge reads
     *  (bodies, base64, JIDs in attributes) is carried in. */
    fun content(): String = text.toString().trim()
}
