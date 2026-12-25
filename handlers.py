"""Global Delta Chat event handlers: system-message (member join/leave)
handling for catalog chats/channels + welcome greetings, and the catch-all
NewMessage handler that ingests channel posts, runs the away-mention
notifier, and dispatches dynamic /chatNN, /dchannelNN, /approveNN,
/declineNN and /contactNN commands.

handle_all_messages has no command filter, so it fires on every incoming
message alongside whichever specific-command handler (if any) also
matches - deltachat2's HookCollection stores hooks in a plain `set`, so
import/registration order has no effect on dispatch order between them;
each handler is independent and simply no-ops when its own condition
doesn't match.
"""
import os
import re
import tempfile
import threading
import time

from deltachat2 import events, MsgData, SystemMessageType

import catalog_review
import channels
import config
import database
import dc_helpers
import mentions
import moderation
import relay_notes
import state
import verdict
import web.routes


# The commands handle_all_messages runs itself (they carry an id, so no command filter matches them). The
# per-sender limit and the membership check of config.dc_cli.on apply to them too.
_DYNAMIC_COMMAND_RE = re.compile(
    r'^/(?:(?:chat|dchannel)(?:desc|web|approve|reject|ban|report)?\s*\d|dchannelpub|(?:approve|decline|contact)\s*\d)',
    re.IGNORECASE)


def _unlink_quietly(path):
    try:
        os.unlink(path)
    except OSError as e:
        config.logger.warning(f"Failed to delete temp vCard file {path}: {e}")


def _send_vcard(bot, accid, chat_id, contact_id):
    """Queues the contact card of /contact<ID>. The event thread does not wait for the paced outbox."""
    vcard_content = bot.rpc.make_vcard(accid, [contact_id])
    with tempfile.NamedTemporaryFile(suffix=".vcf", mode="w", delete=False) as f:
        f.write(vcard_content)
        path = f.name
    data = MsgData(file=path, viewtype="Vcard")
    sent = dc_helpers.outbox.submit(lambda: dc_helpers._send_now(bot, accid, chat_id, data),
                                    priority=dc_helpers.PRIO_REPLY, label=f"vCard to chat {chat_id}")
    sent.add_done_callback(lambda _done: _unlink_quietly(path))  # the core reads the file when it sends


def _notify_about_away(bot, accid, msg, away_map):
    """Tells the author of `msg` privately about away members they replied to or named."""
    wanted = []  # (contact id, True when named by a reply)
    quote = getattr(msg, "quote", None)
    if isinstance(quote, dict) and quote.get('message_id'):
        try:
            quoted_sender_id = bot.rpc.get_message(accid, quote['message_id']).from_id
            if quoted_sender_id in away_map:
                wanted.append((quoted_sender_id, True))
        except Exception as e:
            config.logger.error(f"Error checking quote sender in away check: {e}")

    # The away table is intersected with the chat's member ids (cached for MEMBER_CACHE_SECONDS) first,
    # so a message in a chat with no away member costs no RPC and no query
    member_ids = dc_helpers.get_chat_member_ids(bot, accid, msg.chat_id) or set()
    replied = {cid for cid, _ in wanted}
    wanted += [(cid, False) for cid in away_map if cid in member_ids and cid not in replied]
    wanted = [(cid, reply) for cid, reply in wanted
              if cid > 9 and cid != msg.from_id and cid != config.DC_CONTACT_ID_SELF]
    if not wanted:
        return

    # One query and one batch of contacts, however many members are away
    notified = database.get_away_notified(msg.from_id)
    wanted = [(cid, reply) for cid, reply in wanted if (cid, away_map[cid][1]) not in notified]
    if not wanted:
        return
    contacts = dc_helpers.get_contacts_map(bot, accid, [cid for cid, _ in wanted])
    message_text = (msg.text or "").lower()
    private_chat_id = recipient_key = None
    for contact_id, is_reply in wanted:
        contact = contacts.get(contact_id)
        if contact is None:
            continue
        try:
            names = [n.strip().lower() for n in (contact.name, contact.display_name) if n]
            if not is_reply and not any(
                    len(name) >= 2 and re.search(r'(?<!\w)' + re.escape(name) + r'(?!\w)', message_text)
                    for name in names):
                continue
            recipient_key = recipient_key or dc_helpers.sender_key(bot, accid, msg.from_id)
            away_key = dc_helpers.sender_key(bot, accid, contact_id)
            if not state._away_pair_buckets.allow((recipient_key, away_key)):
                continue
            if not state._away_recipient_buckets.allow(recipient_key):
                return
            away_text, away_updated_at = away_map[contact_id]
            database.mark_notified_away(contact_id, msg.from_id, away_updated_at)
            private_chat_id = private_chat_id or bot.rpc.create_chat_by_contact_id(accid, msg.from_id)
            away_name = contact.name or contact.display_name or contact.address or "User"
            dc_helpers._send(bot, accid, private_chat_id,
                             f"_{dc_helpers.one_line(away_name, 60)} is away: "
                             f"{dc_helpers.quote_untrusted(away_text, config.AWAY_MAX_TEXT)}_")
        except Exception as e:
            config.logger.error(f"Error checking contact {contact_id} in away check: {e}")


def _revoke_used_invite(bot, accid, dc_chat_id):
    """Somebody joined a private catalog chat that has an open single-use link: the link ends here."""
    catalog_chat = database.get_catalog_chat_by_chat_id(dc_chat_id)
    if not catalog_chat or not catalog_chat.get('is_private') or not catalog_chat.get('invite_link'):
        return
    dc_helpers.withdraw_invite_link(bot, accid, dc_chat_id, catalog_chat['invite_link'])
    invite_msg_id = catalog_chat.get('invite_msg_id')
    if invite_msg_id:
        # Deleting for all is a message too: through the outbox, after the more urgent sends
        dc_helpers.outbox.submit(lambda: _expire_invite_message(bot, accid, dc_chat_id, invite_msg_id),
                                 priority=dc_helpers.PRIO_LOW, label=f"expire invite {invite_msg_id}")
    database.update_catalog_chat_invite_link(dc_chat_id, None, None)


def _expire_invite_message(bot, accid, dc_chat_id, invite_msg_id):
    """Deletes a used single-use invite for everyone, or marks it expired if that fails."""
    try:
        bot.rpc.delete_messages_for_all(accid, [invite_msg_id])
        config.logger.info(f"Deleted invite message {invite_msg_id} for all in private chat {dc_chat_id}")
    except Exception as del_err:
        config.logger.warning(f"Failed to delete invite message {invite_msg_id} for all: {del_err}. Attempting to edit instead...")
        try:
            bot.rpc.send_edit_request(accid, invite_msg_id, "❌ This single-use invite link has expired.")
            config.logger.info(f"Edited invite message {invite_msg_id} to mark as expired")
        except Exception as edit_err:
            config.logger.error(f"Failed to edit invite message {invite_msg_id}: {edit_err}")


# (chat_id, contact_id) -> time of the last welcome. A join through an invite link can reach the bot as
# two "member added" info messages a second apart (seen 2026-11-26), and each used to get a greeting.
_WELCOME_DEDUP_SECONDS = 120
_recent_welcomes: dict = {}
_recent_welcomes_lock = threading.Lock()


def _welcome_is_duplicate(chat_id, contact_id) -> bool:
    now = time.time()
    with _recent_welcomes_lock:
        if len(_recent_welcomes) > 2000:
            for key in [k for k, t in _recent_welcomes.items() if now - t > _WELCOME_DEDUP_SECONDS]:
                del _recent_welcomes[key]
        last = _recent_welcomes.get((chat_id, contact_id), 0)
        if now - last < _WELCOME_DEDUP_SECONDS:
            return True
        _recent_welcomes[(chat_id, contact_id)] = now
        return False


# The decorator must sit right on this function: from v2.38.0 to v2.44.2 a helper inserted above
# took it, every info message raised a TypeError and this handler never ran
@config.dc_cli.on(events.NewMessage(is_info=True, is_bot=None, is_outgoing=None))
def handle_dc_info_message(bot, accid, event):
    msg = event.msg
    dc_chat_id = msg.chat_id
    
    smt = msg.system_message_type
    smt_str = str(smt).lower() if smt is not None else ""
    msg_text = (msg.text or "").lower()
    
    # DEBUG, not INFO: the text carries member names and group events
    config.logger.debug(f"handle_dc_info_message: dc_chat_id={dc_chat_id}, smt={smt!r}, smt_str={smt_str!r}, msg_text={msg_text!r}")
    
    # Channel renamed / new picture: refresh the catalog. Handled first and returned
    # early, because the member-event text fallback below matches words like
    # "added"/"removed" that can appear inside a channel's new name.
    if smt in (SystemMessageType.GROUP_NAME_CHANGED, SystemMessageType.GROUP_IMAGE_CHANGED):
        if database.get_catalog_channel_by_chat_id(dc_chat_id):
            channels.sync_channel_profile(bot, accid, dc_chat_id)
        return

    is_member_event = False
    is_join_event = False
    is_remove_event = False
    try:
        if smt == SystemMessageType.MEMBER_ADDED_TO_GROUP:
            is_member_event = True
            is_join_event = True
        elif smt == SystemMessageType.MEMBER_REMOVED_FROM_GROUP:
            is_member_event = True
            is_remove_event = True
    except Exception:
        pass
        
    if not is_member_event:
        # Only the system message type, never the text: the text carries names chosen by members
        is_member_event = any(kw in smt_str for kw in ("memberadded", "memberremoved", "member_added", "member_removed"))
        is_join_event = any(kw in smt_str for kw in ("memberadded", "member_added"))
        is_remove_event = any(kw in smt_str for kw in ("memberremoved", "member_removed"))

    info_contact_id = None
    for attr_name in ('info_contact_id', 'infoContactId'):
        val = getattr(msg, attr_name, None)
        if val:
            info_contact_id = val
            break
    if not info_contact_id and isinstance(msg, dict):
        info_contact_id = msg.get('info_contact_id') or msg.get('infoContactId')

    is_self_removed = False
    if is_remove_event:
        if info_contact_id == config.DC_CONTACT_ID_SELF:
            is_self_removed = True
        elif info_contact_id is None:
            # No contact id: only a membership check can tell (never the text, it holds member names)
            try:
                contacts = bot.rpc.get_chat_contacts(accid, dc_chat_id)
                if config.DC_CONTACT_ID_SELF not in contacts:
                    is_self_removed = True
            except Exception:
                is_self_removed = True

    # A used single-use link of a private chat is withdrawn first: also when the joiner is removed as banned
    if is_join_event:
        try:
            _revoke_used_invite(bot, accid, dc_chat_id)
        except Exception as e:
            config.logger.error(f"Failed to withdraw the used invite link of chat {dc_chat_id}: {e}")

    # A banned person was added (by the bot's invite link or by a member): remove them again
    if is_join_event:
        try:
            if moderation.enforce_ban_on_join(bot, accid, dc_chat_id, info_contact_id):
                return
        except Exception as e:
            config.logger.error(f"Ban check failed for contact {info_contact_id} in chat {dc_chat_id}: {e}")
        if isinstance(info_contact_id, int) and (info_contact_id > 9 or info_contact_id == config.DC_CONTACT_ID_SELF):
            try:
                database.record_member_added(dc_chat_id, info_contact_id, time.time())
            except Exception as e:
                config.logger.error(f"Failed to record the addition of contact {info_contact_id} to chat {dc_chat_id}: {e}")

    if is_member_event:
        catalog_channel = database.get_catalog_channel_by_chat_id(dc_chat_id)
        if catalog_channel:
            if is_self_removed:
                database.remove_catalog_channel(dc_chat_id)
                web.routes.invalidate_channel_cache(chat_id=dc_chat_id, token=catalog_channel.get('token'))
                config.logger.info(f"Bot was removed from channel {dc_chat_id} ('{catalog_channel.get('name')}'). Soft-removed channel from catalog.")
                return
            else:
                try:
                    contacts = bot.rpc.get_chat_contacts(accid, dc_chat_id)
                    member_count = sum(1 for c in contacts if c != config.DC_CONTACT_ID_SELF)
                    database.update_catalog_channel_member_count(dc_chat_id, member_count)
                    config.logger.info(f"Updated member count for catalog channel {dc_chat_id} to {member_count}")
                except Exception as e:
                    config.logger.debug(f"Failed to update member count for catalog channel {dc_chat_id}: {e}")

        catalog_chat = database.get_catalog_chat_by_chat_id(dc_chat_id)
        if catalog_chat:
            if is_self_removed:
                database.remove_catalog_chat(dc_chat_id)
                config.logger.info(f"Bot was removed from chat {dc_chat_id} ('{catalog_chat.get('name')}'). Removed chat from catalog.")
                return
            try:
                contacts = bot.rpc.get_chat_contacts(accid, dc_chat_id)
                member_count = sum(1 for c in contacts if c != 1)
                database.update_catalog_chat_member_count(dc_chat_id, member_count)
                config.logger.info(f"Updated member count for catalog chat {dc_chat_id} to {member_count}")
                
                # Check if it was a join event and welcome is enabled
                if is_join_event and catalog_chat.get('welcome_enabled'):
                    new_member_id = info_contact_id
                    config.logger.info(f"Welcome greeting: join event in chat {dc_chat_id}, msg.text={msg.text!r}, info_contact_id={new_member_id!r}")
                    
                    # Parse the system message text to extract who was added
                    # DC system messages look like:
                    #   "Member Name added by Admin Name."
                    #   "Member added by Admin."  
                    #   "You added Member Name."
                    #   "Member Name (addr@example.com) added by ..."
                    if not new_member_id and msg.text:
                        text = msg.text.strip().rstrip('.')
                        added_name = None
                        
                        # Pattern: "You added <name>"
                        m = re.match(r'^[Yy]ou added (.+)$', text)
                        if m:
                            added_name = m.group(1).strip()
                        
                        # Pattern: "<name> added by <someone>"
                        if not added_name:
                            m = re.match(r'^(.+?)\s+added\s+by\s+.+$', text, re.IGNORECASE)
                            if m:
                                added_name = m.group(1).strip()
                        
                        # Pattern: "<name> added" (no "by")
                        if not added_name:
                            m = re.match(r'^(.+?)\s+added$', text, re.IGNORECASE)
                            if m:
                                added_name = m.group(1).strip()
                        
                        # Pattern: "Member <name> joined" or "<name> joined"
                        if not added_name:
                            m = re.match(r'^(?:Member\s+)?(.+?)\s+joined$', text, re.IGNORECASE)
                            if m:
                                added_name = m.group(1).strip()
                        
                        config.logger.info(f"Welcome greeting: parsed added_name={added_name!r} from text={msg.text!r}")
                        
                        if added_name:
                            # Try lookup by email address first
                            try:
                                new_member_id = bot.rpc.lookup_contact_id_by_addr(accid, added_name)
                            except Exception:
                                new_member_id = None
                            
                            # Try finding in chat contacts by name/address
                            if not new_member_id:
                                new_member_id = dc_helpers.find_contact_in_chat(bot, accid, dc_chat_id, added_name)
                            
                            config.logger.info(f"Welcome greeting: lookup for {added_name!r} -> contact_id={new_member_id!r}")
                    
                    # Last resort: if we detected a join but couldn't identify who,
                    # check from_id (the person who triggered the event)
                    if not new_member_id and msg.from_id and msg.from_id != 1:
                        # from_id in a join info message is usually the person who added,
                        # not the person who was added — so skip this for self-join scenarios
                        config.logger.info(f"Welcome greeting: could not resolve new member, from_id={msg.from_id}")
                    
                    config.logger.info(f"Welcome greeting: resolved new_member_id={new_member_id!r}")
                    if new_member_id and new_member_id != 1 and _welcome_is_duplicate(dc_chat_id, new_member_id):
                        config.logger.info(f"Welcome greeting: {new_member_id} was greeted in chat {dc_chat_id} "
                                           f"less than {_WELCOME_DEDUP_SECONDS} s ago, not again")
                    elif new_member_id and new_member_id != 1:
                        try:
                            contact = bot.rpc.get_contact(accid, new_member_id)
                            member_name = contact.name or contact.display_name or contact.address or "New member"
                            user_chat_count = dc_helpers.get_user_chat_count(bot, accid, new_member_id)
                            is_multi = (user_chat_count > 1)
                            
                            database.ensure_contact_first_seen(new_member_id, time.time())
                            age = dc_helpers._get_contact_age_indicator(new_member_id, is_multi_chat=is_multi)
                            
                            chat_name = catalog_chat['name']
                            welcome_suffix = f" {catalog_chat['welcome_text']}" if catalog_chat.get('welcome_text') else ""
                            
                            welcome_msg = f"👋🏻 {age} **{member_name}**, welcome to {chat_name} group!{welcome_suffix}"
                            dc_helpers._send(bot, accid, dc_chat_id, welcome_msg)
                            config.logger.info(f"Welcome greeting sent for {member_name} in chat {dc_chat_id}")
                            try:
                                relay_notes.note_after_welcome(bot, accid, dc_chat_id, new_member_id,
                                                               name=member_name, primary_addr=contact.address)
                            except Exception as note_err:
                                config.logger.error(f"Relay note after welcome failed: {note_err}")
                        except Exception as welcome_err:
                            config.logger.error(f"Failed to send welcome greeting: {welcome_err}")
            except Exception as e:
                config.logger.error(f"Failed to update catalog chat member count: {e}")


@config.dc_cli.on(events.NewMessage(is_bot=None))
def handle_source_message(bot, accid, event):
    """HELLO_ACK and VERDICT_RESP of a paired Uptime node. Uptime is a bot, and the default NewMessage filter
    (is_bot=False) never matches a bot's message, so this hook takes messages from bots and users. It only
    answers for source chats (a dict lookup); everything else is left to handle_all_messages."""
    verdict.on_message(bot, accid, event.msg)


@config.dc_cli.on(events.NewMessage)
def handle_all_messages(bot, accid, event):
    """Handle dynamic commands like /contact123"""
    msg = event.msg

    # ── Uptime source chat: whatever an Uptime node says there ends here (an Uptime that does not know the
    # protocol answers with its help text: no relay notes, mentions or away logic). The protocol messages themselves
    # are handled by handle_source_message below. A dict lookup, no query.
    if verdict.is_source_chat(msg.chat_id):
        return

    # ── Public Channel Post Ingestion ──
    try:
        catalog_channel = database.get_catalog_channel_by_chat_id(msg.chat_id)
        if catalog_channel and not getattr(msg, "is_info", False):
            token = catalog_channel.get("token")
            if not token:
                token = database.get_or_create_channel_token(msg.chat_id)
            threading.Thread(
                target=channels._ingest_channel_post,
                args=(bot, accid, msg, catalog_channel, token),
                daemon=True,
            ).start()
    except Exception as e:
        config.logger.error(f"Error ingesting channel post for chat {msg.chat_id}: {e}")
        
    text = (msg.text or "").strip()

    # ── Relay note: the sender's relay is down or a public mail provider ──
    # The one place for DMs and commands: dc_helpers._send has no sender, and the command
    # handlers are separate hooks, so the note is a message of its own (relay_notes.py)
    try:
        relay_notes.maybe_note_for_message(bot, accid, event)
    except Exception as e:
        config.logger.error(f"Relay note check failed for message {getattr(msg, 'id', None)}: {e}")

    # ── @Nick mention: reply to Nick's last message so they get notified ──
    if text.startswith("@") and not getattr(msg, "is_info", False):
        mentions.handle_mention_async(bot, accid, msg)
    
    # ── Away Check ──
    # The away table is tiny and cached (database.get_all_away_status): when nobody is away, a message
    # costs no RPC and no query here; otherwise the table is intersected with the cached member ids
    away_map = (database.get_all_away_status()
                if msg.from_id > 9 and msg.from_id != config.DC_CONTACT_ID_SELF and not text.startswith("/") else {})
    if away_map:
        try:
            _notify_about_away(bot, accid, msg, away_map)
        except Exception as e:
            config.logger.error(f"Away check failed for message {getattr(msg, 'id', None)}: {e}")

    if _DYNAMIC_COMMAND_RE.match(text) and not config._command_allowed(bot, accid, event):
        return

    # Catalog review and reports: /chatapprove<ID>, /dchannelreport<ID>, /dchannelweb<ID>on, ...
    # Checked first: they start with /chat and /dchannel like the commands below.
    if text.startswith(("/chat", "/dchannel")) and catalog_review.handle_dynamic_command(bot, accid, msg, text):
        return

    # Handle /chatdesc<ID> command
    if text.startswith("/chatdesc"):
        m = re.match(r'^/chatdesc(\d+)(?:\s+(.*))?$', text, re.IGNORECASE)
        if m:
            if not dc_helpers._is_dc_admin(bot, accid, msg.from_id):
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Only the bot administrator can use this command.")
                return
                
            catalog_id = int(m.group(1))
            new_desc = m.group(2).strip() if m.group(2) else ""
            
            catalog_chat = database.get_catalog_chat_by_id(catalog_id)
            if not catalog_chat:
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Chat with this number was not found in the catalog.")
                return
                
            database.update_catalog_chat_description(catalog_id, new_desc)
            dc_helpers._send(bot, accid, msg.chat_id, f"✅ Description for chat **{catalog_chat['name']}** has been updated.")
            return

    # 1. Handle /chat<ID> command (but NOT /chats)
    elif text.startswith("/chat") and not (text == "/chats" or text.startswith("/chats ")):
        m = re.match(r'^/chat(\d+)(?:\s+(.*))?$', text, re.IGNORECASE)
        if m:
            catalog_id = int(m.group(1))
            message_payload = m.group(2).strip() if m.group(2) else ""
            
            # Lookup catalog chat
            catalog_chat = database.get_catalog_chat_by_id(catalog_id)
            # A chat waiting for review hands out no invites
            if not catalog_chat or (catalog_chat.get('status') or 'approved') != 'approved':
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Chat with this number was not found in the catalog.")
                return

            chat_id = catalog_chat['chat_id']
            
            # Check if user is already in the chat (member ids cached for a minute, not read per request)
            try:
                contacts = dc_helpers.get_chat_member_ids(bot, accid, chat_id)
                if contacts is not None and msg.from_id in contacts:
                    dc_helpers._send(bot, accid, msg.chat_id, "ℹ️ You are already a member of this chat.")
                    return
            except Exception as e:
                config.logger.error(f"Failed to check contacts for join request: {e}")

            if not catalog_chat['is_private']:
                # Public chat: immediately generate invite link and send it
                try:
                    qrdata = bot.rpc.get_chat_securejoin_qr_code(accid, chat_id)
                    invite_link = qrdata
                    if qrdata.startswith("OPEN-CHAT:"):
                        invite_link = "https://i.delta.chat/#" + qrdata[10:]
                    elif qrdata.startswith("OPEN:"):
                        invite_link = "https://i.delta.chat/#" + qrdata[5:]
                    elif qrdata.startswith("dcqr://"):
                        invite_link = "https://i.delta.chat/#" + qrdata[7:]
                        
                    dc_helpers._send(bot, accid, msg.chat_id,
                                     f"🔗 Invite link to chat **{catalog_chat['name']}**:\n{invite_link}\n\n"
                                     f"🚩 Spam or scam? /chatreport{catalog_id} <reason>")
                except Exception as e:
                    config.logger.error(f"Failed to generate invite: {e}")
                    dc_helpers._send(bot, accid, msg.chat_id, "❌ Failed to generate invite link.")
            else:
                # Private chat: request confirmation from participants in the chat.
                # The request is posted into the private group with text chosen by the sender, so it is
                # limited: a cooldown per sender, one open request per sender and chat, a short one-line
                # text, and nothing from a banned key.
                now = time.time()
                if now - state._join_request_anti_spam.get(msg.from_id, 0) < config.JOIN_REQUEST_COOLDOWN_SECONDS:
                    dc_helpers._send(bot, accid, msg.chat_id, "⏳ Please wait a little before sending another join request.")
                    return
                state._join_request_anti_spam[msg.from_id] = now
                try:
                    if database.count_banned() and any(database.is_fingerprint_banned(fp)
                                                       for fp in moderation._fingerprints(bot, accid, msg.from_id)):
                        dc_helpers._send(bot, accid, msg.chat_id, "❌ You cannot send join requests.")
                        return
                    contact = bot.rpc.get_contact(accid, msg.from_id)
                    requester_name = dc_helpers.quote_untrusted(
                        contact.name or contact.display_name or contact.address or "Unknown", config.JOIN_REQUEST_MAX_NAME)
                    message_payload = dc_helpers.quote_untrusted(message_payload, config.JOIN_REQUEST_MAX_TEXT)
                    request_id, created = database.add_pending_request_once(
                        catalog_id, chat_id, msg.from_id, requester_name, message_payload,
                        config.JOIN_REQUEST_OPEN_DAYS * 86400)
                    if not created:
                        dc_helpers._send(bot, accid, msg.chat_id,
                                         "ℹ️ You already have a join request waiting for this chat. Please wait for approval.")
                        return
                    user_chat_count = dc_helpers.get_user_chat_count(bot, accid, msg.from_id)
                    database.ensure_contact_first_seen(msg.from_id, time.time())
                    age = dc_helpers._get_contact_age_indicator(msg.from_id)

                    if message_payload:
                        req_msg = (
                            f"{age} **{requester_name}** (💬 {user_chat_count}) wants to join this chat with following message: {message_payload}\n"
                            f"To approve: reply with /approve{request_id}\n"
                            f"To decline: reply with /decline{request_id} (optional comment after command)"
                        )
                    else:
                        req_msg = (
                            f"{age} **{requester_name}** (💬 {user_chat_count}) wants to join this chat.\n"
                            f"To approve: reply with /approve{request_id}\n"
                            f"To decline: reply with /decline{request_id} (optional comment after command)"
                        )
                    
                    dc_helpers._send(bot, accid, chat_id, req_msg)
                    dc_helpers._send(bot, accid, msg.chat_id, "⏳ Your request to join has been sent to group members. Please wait for approval.")
                except Exception as e:
                    config.logger.error(f"Failed to create join request: {e}")
                    return

    # Handle /dchanneldesc<ID> command
    elif text.startswith("/dchanneldesc"):
        m = re.match(r'^/dchanneldesc(\d+)(?:\s+(.*))?$', text, re.IGNORECASE)
        if m:
            if not dc_helpers._is_dc_admin(bot, accid, msg.from_id):
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Only the bot administrator can use this command.")
                return
                
            catalog_id = int(m.group(1))
            new_desc = m.group(2).strip() if m.group(2) else ""
            
            channel = database.get_catalog_channel_by_id(catalog_id)
            if not channel:
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Channel with this number was not found in the catalog.")
                return
                
            database.update_catalog_channel_description(catalog_id, new_desc)
            dc_helpers._send(bot, accid, msg.chat_id, f"✅ Description for channel **{channel['name']}** has been updated.")
            return

    # Handle /dchannelpub<ID>on and /dchannelpub<ID>off command
    elif text.startswith("/dchannelpub"):
        m = re.match(r'^/dchannelpub\s*(\d+)\s*(on|off)$', text, re.IGNORECASE)
        if m:
            if not dc_helpers._is_dc_admin(bot, accid, msg.from_id):
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Only the bot administrator can use this command.")
                return
            catalog_id = int(m.group(1))
            action = m.group(2).lower()
            channel = database.get_catalog_channel_by_id(catalog_id, include_deleted=False)
            if not channel:
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Channel with this number was not found in the catalog.")
                return

            new_status = 1 if action == "on" else 0
            database.set_catalog_channel_public(catalog_id, new_status)
            web.routes.invalidate_channel_cache(chat_id=channel['chat_id'], token=channel.get('token'))

            if new_status == 1:
                dc_helpers._send(
                    bot, accid, msg.chat_id,
                    f"✅ Channel **{channel['name']}** (ID: {catalog_id}) is now **public**.\n"
                    f"It is visible in /dchannels and on the web landing page."
                )
            else:
                dc_helpers._send(
                    bot, accid, msg.chat_id,
                    f"🔒 Channel **{channel['name']}** (ID: {catalog_id}) is now **unlisted**.\n"
                    f"It is hidden from the public /dchannels list and landing page, but its web preview and RSS feed remain active."
                )
            return
        else:
            if not dc_helpers._is_dc_admin(bot, accid, msg.from_id):
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Only the bot administrator can use this command.")
                return
            dc_helpers._send(bot, accid, msg.chat_id, "Usage: `/dchannelpub<ID>on` or `/dchannelpub<ID>off` (e.g. `/dchannelpub42on`).")
            return

    # Handle /dchannel<ID> command (but NOT /dchannels or /dchannelpub)
    elif text.startswith("/dchannel") and not (text == "/dchannels" or text.startswith("/dchannels ") or text.startswith("/dchannelpub")):
        m = re.match(r'^/dchannel(\d+)', text, re.IGNORECASE)
        if m:
            catalog_id = int(m.group(1))
            channel = database.get_catalog_channel_by_id(catalog_id, include_deleted=True)
            if not channel:
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Channel with this number was not found in the catalog.")
                return
            if channel.get('is_deleted'):
                dc_helpers._send(bot, accid, msg.chat_id, f"ℹ️ Channel **{channel['name']}** was removed from the public catalog.")
                return

            is_pub = bool(channel.get('is_public', 1))
            is_admin = dc_helpers._is_dc_admin(bot, accid, msg.from_id)
            if not is_pub and not is_admin:
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Channel with this number was not found in the catalog.")
                return
                
            invite_link = channel.get('invite_link')
            token = channel.get('token')
            if not token:
                token = database.get_or_create_channel_token(channel['chat_id'])
            base_url = database.get_config("base_url") or os.getenv("BASE_URL") or ""
            preview_url = f"{base_url.rstrip('/')}/c/{token}" if base_url else f"/c/{token}"

            if is_pub:
                header_str = f"📢 **{channel['name']}**"
            elif channel.get('status') == 'pending':
                header_str = f"📢 **{channel['name']}** ⏳ [Pending review]"
            else:
                header_str = f"📢 **{channel['name']}** 🔒 [Unlisted]"
            response_lines = [header_str]
            if channel.get('description'):
                response_lines.append(f"{channel['description']}\n")
            if invite_link:
                if invite_link.startswith("OPEN-CHAT:"):
                    join_link = "https://i.delta.chat/#" + invite_link[10:]
                elif invite_link.startswith("OPEN:"):
                    join_link = "https://i.delta.chat/#" + invite_link[5:]
                elif invite_link.startswith("dcqr://"):
                    join_link = "https://i.delta.chat/#" + invite_link[7:]
                else:
                    join_link = invite_link
                response_lines.append(f"🔗 Invite link: {join_link}")
            if database.channel_web_visible(channel):
                response_lines.append(f"🌐 Web preview: {preview_url}")
            elif is_admin:
                response_lines.append(f"🌐 Web mirroring is off: /dchannelweb{catalog_id}on")
            if is_admin and channel.get('status') == 'pending':
                response_lines.append(f"Review: /dchannelapprove{catalog_id}  /dchannelreject{catalog_id} [reason]")
            elif not is_pub and is_admin:
                response_lines.append(f"Publish: /dchannelpub{catalog_id}on")
            if is_pub:
                response_lines.append(f"🚩 Spam or scam? /dchannelreport{catalog_id} <reason>")

            dc_helpers._send(bot, accid, msg.chat_id, "\n".join(response_lines))
            return
 
    # 2. Handle /approve<ID> command
    # Architectural Note: /approve and /decline intentionally allow any group member to participate
    # in membership approval (community-driven self-moderation). No admin check is required.
    elif text.startswith("/approve"):
        m = re.match(r'^/approve(\d+)$', text, re.IGNORECASE)
        if m:
            request_id = int(m.group(1))
            req = database.get_pending_request(request_id)
            if not req:
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Request not found.")
                return
            if req['approved'] == 1:
                dc_helpers._send(bot, accid, msg.chat_id, "ℹ️ This request has already been approved.")
                return
            elif req['approved'] == 2:
                dc_helpers._send(bot, accid, msg.chat_id, "ℹ️ This request has already been declined.")
                return
            if req['chat_id'] != msg.chat_id:
                dc_helpers._send(bot, accid, msg.chat_id, "❌ You can only approve this request in the corresponding group chat.")
                return
                
            try:
                # Generate single-use invite link
                qrdata = bot.rpc.get_chat_securejoin_qr_code(accid, req['chat_id'])
                invite_link = qrdata
                if qrdata.startswith("OPEN-CHAT:"):
                    invite_link = "https://i.delta.chat/#" + qrdata[10:]
                elif qrdata.startswith("OPEN:"):
                    invite_link = "https://i.delta.chat/#" + qrdata[5:]
                elif qrdata.startswith("dcqr://"):
                    invite_link = "https://i.delta.chat/#" + qrdata[7:]
                
                # Cache the invite link in catalog_chats as the active single-use link
                database.update_catalog_chat_invite_link(req['chat_id'], qrdata)
                
                # Mark request as approved
                database.approve_pending_request(request_id)
                
                # Get requester's private chat_id
                user_chat_id = bot.rpc.create_chat_by_contact_id(accid, req['requester_contact_id'])
                
                catalog_chat = database.get_catalog_chat_by_chat_id(req['chat_id'])
                chat_name = catalog_chat['name'] if catalog_chat else "Group"
                
                dc_helpers._send(bot, accid, user_chat_id, 
                      f"✅ Your request to join chat **{chat_name}** has been approved!\n\n"
                      f"Single-use invite link:\n{invite_link}\n\n"
                      f"⚠️ This invite link is single-use and will be invalidated after one connection.")
                      
                dc_helpers._send(bot, accid, msg.chat_id, f"✅ Request approved. A single-use invite link has been sent to **{req['requester_name']}**.")
            except Exception as e:
                config.logger.error(f"Failed to approve request {request_id}: {e}")
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Error while approving request.")
            return

    # 3. Handle /decline<ID> [comment] command
    elif text.startswith("/decline"):
        m = re.match(r'^/decline(\d+)(?:\s+(.*))?$', text, re.IGNORECASE)
        if m:
            request_id = int(m.group(1))
            reason = m.group(2).strip() if m.group(2) else ""
            
            req = database.get_pending_request(request_id)
            if not req:
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Request not found.")
                return
            if req['approved'] == 1:
                dc_helpers._send(bot, accid, msg.chat_id, "ℹ️ This request has already been approved.")
                return
            elif req['approved'] == 2:
                dc_helpers._send(bot, accid, msg.chat_id, "ℹ️ This request has already been declined.")
                return
            if req['chat_id'] != msg.chat_id:
                dc_helpers._send(bot, accid, msg.chat_id, "❌ You can only decline this request in the corresponding group chat.")
                return
                
            try:
                # Mark request as declined
                database.decline_pending_request(request_id)
                
                # Get requester's private chat_id
                user_chat_id = bot.rpc.create_chat_by_contact_id(accid, req['requester_contact_id'])
                
                catalog_chat = database.get_catalog_chat_by_chat_id(req['chat_id'])
                chat_name = catalog_chat['name'] if catalog_chat else "Group"
                
                reason = dc_helpers.quote_untrusted(reason, config.JOIN_REQUEST_MAX_TEXT)
                if reason:
                    decline_msg = f"❌ Your request to join chat **{chat_name}** has been declined.\nComment: {reason}"
                else:
                    decline_msg = f"❌ Your request to join chat **{chat_name}** has been declined."
                
                dc_helpers._send(bot, accid, user_chat_id, decline_msg)
                dc_helpers._send(bot, accid, msg.chat_id, f"❌ Request declined. The user has been notified.")
            except Exception as e:
                config.logger.error(f"Failed to decline request {request_id}: {e}")
                dc_helpers._send(bot, accid, msg.chat_id, "❌ Error while declining request.")
            return

    # 3. Original contact sharing logic
    elif text.startswith("/contact"):
        config.logger.debug(f"Processing contact request: {text}")
        try:
            id_str = text[8:].strip()
            if id_str.isdigit():
                contact_id = int(id_str)
                # Verify contact exists and is in the same chat
                try:
                    chat_contacts = bot.rpc.get_chat_contacts(accid, msg.chat_id)
                    # Convert to set of ints for robust comparison
                    chat_contact_ids = set()
                    for c in chat_contacts:
                        try:
                            chat_contact_ids.add(int(c))
                        except (ValueError, TypeError):
                            continue
                    
                    if contact_id in chat_contact_ids or dc_helpers._is_dc_admin(bot, accid, msg.from_id):
                        config.logger.debug(f"Sharing contact {contact_id} in chat {msg.chat_id}")
                        _send_vcard(bot, accid, msg.chat_id, contact_id)
                    else:
                        config.logger.warning(f"User {msg.from_id} tried to access contact {contact_id} not in chat {msg.chat_id}")
                except Exception as e:
                    config.logger.error(f"Error in contact security check: {e}")
        except Exception as e:
            config.logger.error(f"Error parsing contact ID: {e}")
