import asyncio
import json
import logging
import os
import socket
import ipaddress
import sqlite3
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit
from io import BytesIO

from contextlib import suppress
from typing import Optional

from aiogram import Bot, Dispatcher, F, Router
from aiogram.enums import ParseMode
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)
from telethon import TelegramClient, connection, errors as telethon_errors, functions, types, utils
from telethon.errors import FloodWaitError, SessionPasswordNeededError


# ============================================================
# НАСТРОЙКИ
# ============================================================

BOT_TOKEN = "9276806677:AAFJwZtBuEhzqMvWLMi9AslpDDP5rifChQE"
API_ID = 8
API_HASH = "7245de8e747a0d6fbe11f7cc14fcc0bb"
ADMIN_ID = 8339638261

SESSION_NAME = "admin_account"
PROXY_SETTINGS_PATH = Path("socks5_settings.json")
DB_PATH = "bot.db"
DOWNLOAD_DIR = "downloads"

# Пауза между отправками в группы.
GROUP_SEND_DELAY = 0.05



# ============================================================
# ЛОГИ
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)

logger = logging.getLogger(__name__)


# ============================================================
# TELEGRAM / AIOGRAM
# ============================================================

bot = Bot(BOT_TOKEN)
router = Router()
dp = Dispatcher(storage=MemoryStorage())
dp.include_router(router)

# Конфигурация загружается до создания Telethon-клиента. При первом запуске
# без явного выбора соединения пользовательский аккаунт НЕ подключается.
def load_proxy_settings():
    if not PROXY_SETTINGS_PATH.exists():
        return False, None
    try:
        data = json.loads(PROXY_SETTINGS_PATH.read_text(encoding="utf-8"))
        if data.get("type") == "direct":
            return True, None
        if data.get("type") != "socks5":
            raise ValueError("Неизвестный тип прокси")
        host = data["host"]
        port = data["port"]
        username = data.get("username")
        password = data.get("password")
        if not isinstance(host, str) or not host.strip():
            raise ValueError("Пустой адрес SOCKS5")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Некорректный порт SOCKS5")
        return True, {"host": host, "port": port,
                      "username": username, "password": password}
    except (ValueError, TypeError, KeyError, OSError) as exc:
        logger.error("Не удалось загрузить SOCKS5-конфигурацию: %s", type(exc).__name__)
        # Никакого автоматического fallback на прямое соединение.
        return False, None


def save_proxy_settings(config):
    data = ({"type": "direct"} if config is None else
            {"type": "socks5", **config})
    # Учётные данные хранятся локально, доступ к файлу ограничен владельцем.
    temp = PROXY_SETTINGS_PATH.with_name(PROXY_SETTINGS_PATH.name + ".tmp")
    descriptor = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(data, output, ensure_ascii=False)
        os.replace(temp, PROXY_SETTINGS_PATH)
        if os.name == "posix":
            os.chmod(PROXY_SETTINGS_PATH, 0o600)
    finally:
        with suppress(FileNotFoundError):
            temp.unlink()


class BuiltinSocks5Connection(connection.ConnectionTcpFull):
    """SOCKS5 поверх стандартной библиотеки Python, без python-socks/PySocks.

    Telethon управляет созданием соединений и реконнектами. Переопределяется
    только создание TCP-сокета до дата-центра через SOCKS5.
    """

    async def _proxy_connect(self, timeout=None, local_addr=None):
        config = self._proxy
        if not isinstance(config, dict) or config.get("proxy_type") != "socks5":
            raise ValueError("Поддерживается только SOCKS5")

        async def connect_through_socks5():
            loop = asyncio.get_running_loop()
            sock = None

            async def read_exact(size):
                parts = bytearray()
                while len(parts) < size:
                    chunk = await loop.sock_recv(sock, size - len(parts))
                    if not chunk:
                        raise ConnectionError("SOCKS5-сервер закрыл соединение")
                    parts.extend(chunk)
                return bytes(parts)

            try:
                # Локально определяется только адрес самого прокси-сервера;
                # DNS целевого дата-центра при необходимости выполнит SOCKS5.
                candidates = await loop.getaddrinfo(
                    config["addr"], int(config["port"]),
                    type=socket.SOCK_STREAM,
                )
                last_error = None
                for family, kind, proto, _, address in candidates:
                    candidate = socket.socket(family, kind, proto)
                    candidate.setblocking(False)
                    try:
                        if local_addr is not None:
                            candidate.bind(local_addr)
                        await loop.sock_connect(candidate, address)
                    except OSError as exc:
                        last_error = exc
                        candidate.close()
                        continue
                    sock = candidate
                    break
                if sock is None:
                    raise ConnectionError("Не удалось подключиться к SOCKS5-серверу") from last_error

                username = config.get("username")
                password = config.get("password") or ""
                has_auth = bool(username)
                await loop.sock_sendall(sock, b"\x05\x01" + (b"\x02" if has_auth else b"\x00"))
                hello = await read_exact(2)
                if hello[0] != 5 or hello[1] == 255:
                    raise ConnectionError("SOCKS5 не поддерживает выбранный способ авторизации")
                if hello[1] == 2:
                    if not has_auth:
                        raise ConnectionError("SOCKS5 требует логин и пароль")
                    username_bytes = username.encode("utf-8")
                    password_bytes = password.encode("utf-8")
                    if not 1 <= len(username_bytes) <= 255 or len(password_bytes) > 255:
                        raise ValueError("Длина логина или пароля SOCKS5 превышает 255 байт")
                    request = (b"\x01" + bytes([len(username_bytes)]) + username_bytes
                               + bytes([len(password_bytes)]) + password_bytes)
                    await loop.sock_sendall(sock, request)
                    auth_result = await read_exact(2)
                    if auth_result != b"\x01\x00":
                        raise ConnectionError("SOCKS5: неверный логин или пароль")
                elif hello[1] != 0 or has_auth:
                    raise ConnectionError("SOCKS5: неожиданный способ авторизации")

                dest_host = self._ip
                dest_port = int(self._port)
                try:
                    destination_ip = ipaddress.ip_address(dest_host)
                except ValueError:
                    encoded = dest_host.encode("idna")
                    if not 1 <= len(encoded) <= 255:
                        raise ValueError("Некорректное имя целевого сервера")
                    address_data = b"\x03" + bytes([len(encoded)]) + encoded
                else:
                    address_data = ((b"\x01" if destination_ip.version == 4 else b"\x04")
                                    + destination_ip.packed)

                await loop.sock_sendall(
                    sock, b"\x05\x01\x00" + address_data + dest_port.to_bytes(2, "big")
                )
                answer = await read_exact(4)
                if answer[0] != 5 or answer[1] != 0:
                    status = answer[1]
                    raise ConnectionError(f"SOCKS5 не смог соединиться с Telegram (код {status})")
                if answer[3] == 1:
                    await read_exact(4)
                elif answer[3] == 4:
                    await read_exact(16)
                elif answer[3] == 3:
                    hostname_length = (await read_exact(1))[0]
                    await read_exact(hostname_length)
                else:
                    raise ConnectionError("SOCKS5 вернул неизвестный тип адреса")
                await read_exact(2)  # BND.PORT
                return sock
            except BaseException:
                if sock is not None:
                    sock.close()
                raise

        return await asyncio.wait_for(connect_through_socks5(), timeout=timeout)


def new_telethon_client(config):
    if config is None:
        return TelegramClient(SESSION_NAME, API_ID, API_HASH)
    proxy = {
        "proxy_type": "socks5",
        "addr": config["host"],
        "port": config["port"],
        "username": config.get("username") or None,
        "password": config.get("password") or None,
    }
    return TelegramClient(
        SESSION_NAME, API_ID, API_HASH,
        proxy=proxy,
        connection=BuiltinSocks5Connection,
    )


def connection_error_message(exc: Exception) -> str:
    """Информативная ошибка без показа логина/пароля прокси."""
    if isinstance(exc, ModuleNotFoundError):
        missing = getattr(exc, "name", None) or "неизвестный модуль"
        return (
            f"ModuleNotFoundError: не установлен модуль {missing}. "
            "Проверьте установку зависимостей из requirements.txt на хостинге "
            "и перезапустите приложение."
        )
    if isinstance(exc, ImportError):
        missing = getattr(exc, "name", None) or "зависимость"
        return f"ImportError: не удалось импортировать {missing}. Проверьте requirements.txt."
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "Истекло время ожидания подключения к SOCKS5 или Telegram. Проверьте адрес и порт прокси."
    if isinstance(exc, ConnectionError):
        return str(exc) or "SOCKS5-соединение не удалось установить."
    return f"{type(exc).__name__}. Подробности ошибки записаны в лог сервера."


proxy_configured, active_proxy_config = load_proxy_settings()
telethon = new_telethon_client(active_proxy_config)
telethon_lock = asyncio.Lock()
broadcast_lock = asyncio.Lock()
export_lock = asyncio.Lock()
qr_control_lock = asyncio.Lock()
qr_login_task = None


# ============================================================
# FSM
# ============================================================

class LoginStates(StatesGroup):
    waiting_proxy = State()
    waiting_qr = State()
    waiting_phone = State()
    waiting_code = State()
    waiting_password = State()


class AddGroupsStates(StatesGroup):
    waiting_ids = State()


class ChannelStates(StatesGroup):
    waiting_channel = State()


class BroadcastStates(StatesGroup):
    waiting_message = State()
    waiting_confirm = State()


# ============================================================
# БАЗА ДАННЫХ
# ============================================================

def db_connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db_connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS target_channels (
                account_id INTEGER PRIMARY KEY,
                chat_id INTEGER NOT NULL,
                title TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS groups (
                chat_id INTEGER PRIMARY KEY,
                title TEXT,
                added_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.commit()


def get_target_channel(account_id):
    with db_connect() as conn:
        return conn.execute("SELECT chat_id, title FROM target_channels WHERE account_id=?", (account_id,)).fetchone()


def set_target_channel(account_id, chat_id, title):
    with db_connect() as conn:
        conn.execute("INSERT OR REPLACE INTO target_channels VALUES (?, ?, ?)", (account_id, chat_id, title))


def get_groups():
    with db_connect() as conn:
        return conn.execute(
            "SELECT chat_id, title FROM groups ORDER BY added_at"
        ).fetchall()


def add_group(chat_id: int, title: str = ""):
    with db_connect() as conn:
        conn.execute("""
            INSERT INTO groups(chat_id, title)
            VALUES (?, ?)
            ON CONFLICT(chat_id) DO UPDATE SET
                title = excluded.title
        """, (chat_id, title))
        conn.commit()


def delete_group(chat_id: int):
    with db_connect() as conn:
        conn.execute("DELETE FROM groups WHERE chat_id = ?", (chat_id,))
        conn.commit()


def stats():
    return len(get_groups())


# ============================================================
# КЛАВИАТУРЫ
# ============================================================

def main_keyboard():
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="📨 Отправить сообщение",
                    callback_data="broadcast",
                )
            ],
            [InlineKeyboardButton(text="📢 Выбрать канал", callback_data="choose_channel")],
            [
                InlineKeyboardButton(
                    text="➕ Добавить группы списком",
                    callback_data="add_groups",
                )
            ],
            [
                InlineKeyboardButton(
                    text="🔎 Спарсить группы",
                    callback_data="parse_groups",
                )
            ],
            [
                InlineKeyboardButton(
                    text="📋 Список групп",
                    callback_data="groups_list",
                ),
                InlineKeyboardButton(
                    text="📊 Статистика",
                    callback_data="stats",
                ),
            ],
            [
                InlineKeyboardButton(
                    text="📥 Выгрузить чаты",
                    callback_data="export_chat_links",
                )
            ],
            [
                InlineKeyboardButton(
                    text="🔐 Войти в аккаунт",
                    callback_data="login",
                ),
                InlineKeyboardButton(
                    text="👤 Статус аккаунта",
                    callback_data="account_status",
                ),
            ],
            [
                InlineKeyboardButton(
                    text="🌐 Настроить SOCKS5", callback_data="proxy_settings",
                )
            ],
            [
                InlineKeyboardButton(
                    text="🚪 Выйти из аккаунта",
                    callback_data="logout",
                )
            ],
        ]
    )


def cancel_keyboard():
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="❌ Отмена",
                    callback_data="cancel",
                )
            ]
        ]
    )


def confirm_broadcast_keyboard():
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="✅ Начать рассылку",
                    callback_data="broadcast_confirm",
                )
            ],
            [
                InlineKeyboardButton(
                    text="❌ Отмена",
                    callback_data="cancel",
                )
            ],
        ]
    )


# ============================================================
# ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
# ============================================================

def is_admin(user_id: int) -> bool:
    return user_id == ADMIN_ID


async def ensure_telethon_connected():
    global telethon
    if not proxy_configured:
        raise RuntimeError("Сначала выберите SOCKS5 или прямое подключение в панели бота")
    if not telethon.is_connected():
        try:
            await telethon.connect()
        except ValueError as exc:
            if "cannot be reused after logging out" not in str(exc):
                raise
            telethon = new_telethon_client(active_proxy_config)
            await telethon.connect()


async def telethon_authorized() -> bool:
    try:
        await ensure_telethon_connected()
        return await telethon.is_user_authorized()
    except Exception:
        logger.exception("Не удалось проверить авторизацию Telethon")
        return False


async def resolve_group_title(chat_id: int) -> str:
    try:
        await ensure_telethon_connected()
        entity = await telethon.get_entity(chat_id)
        title = getattr(entity, "title", None)
        if title:
            return title

        first_name = getattr(entity, "first_name", None)
        last_name = getattr(entity, "last_name", None)

        name = " ".join(
            x for x in [first_name, last_name] if x
        ).strip()

        return name or str(chat_id)

    except Exception:
        return str(chat_id)


async def download_bot_media(message: Message) -> Optional[str]:
    """
    Скачивает поддерживаемое медиа из сообщения администратора.
    Возвращает путь к локальному файлу.
    """
    os.makedirs(DOWNLOAD_DIR, exist_ok=True)

    downloadable = (
        message.photo
        or message.video
        or message.document
        or message.audio
        or message.voice
        or message.animation
    )

    if not downloadable:
        return None

    file_id = None
    extension = ""

    if message.photo:
        file_id = message.photo[-1].file_id
        extension = ".jpg"

    elif message.video:
        file_id = message.video.file_id
        extension = ".mp4"

    elif message.animation:
        file_id = message.animation.file_id
        extension = ".mp4"

    elif message.audio:
        file_id = message.audio.file_id
        if message.audio.file_name:
            extension = os.path.splitext(message.audio.file_name)[1]
        extension = extension or ".mp3"

    elif message.voice:
        file_id = message.voice.file_id
        extension = ".ogg"

    elif message.document:
        file_id = message.document.file_id
        if message.document.file_name:
            extension = os.path.splitext(message.document.file_name)[1]
        extension = extension or ".bin"

    if not file_id:
        return None

    path = os.path.join(
        DOWNLOAD_DIR,
        f"broadcast_{message.chat.id}_{message.message_id}{extension}",
    )

    tg_file = await bot.get_file(file_id)
    await bot.download_file(tg_file.file_path, destination=path)

    return path


async def save_message_to_saved_messages(message: Message):
    """
    Копирует сообщение, полученное ботом от администратора,
    в Saved Messages авторизованного Telethon-аккаунта.

    Возвращает объект Telethon Message.
    """
    await ensure_telethon_connected()

    if not await telethon.is_user_authorized():
        raise RuntimeError("Telethon-аккаунт не авторизован.")

    text = message.text
    caption = message.caption

    media_path = None

    try:
        if message.photo or message.video or message.document or message.audio or message.voice or message.animation:
            media_path = await download_bot_media(message)

            if not media_path:
                raise RuntimeError("Не удалось скачать вложение.")

            saved = await telethon.send_file(
                "me",
                media_path,
                caption=caption or "",
            )

            return saved

        if text is not None:
            return await telethon.send_message(
                "me",
                text,
                link_preview=False,
            )

        raise RuntimeError(
            "Этот тип сообщения пока не поддерживается. "
            "Используйте текст, фото, видео, GIF, документ, аудио или голосовое."
        )

    finally:
        if media_path and os.path.exists(media_path):
            with suppress(Exception):
                os.remove(media_path)


async def forward_saved_to_group(chat_id: int, saved_message):
    """
    Форвардит сообщение из Saved Messages в группу/канал.
    """
    while True:
        try:
            await telethon.forward_messages(
                chat_id,
                saved_message,
                from_peer="me",
            )
            return

        except FloodWaitError as e:
            logger.warning(
                "FloodWait %s сек. для группы %s",
                e.seconds,
                chat_id,
            )
            await asyncio.sleep(e.seconds + 1)

        except Exception:
            raise


async def perform_broadcast_from_message(message: Message, account_id: int, channel_id: int):
    if broadcast_lock.locked():
        raise RuntimeError("Другая рассылка уже выполняется.")

    async with broadcast_lock:
        groups = get_groups()

        async with telethon_lock:
            await ensure_telethon_connected()
            me = await telethon.get_me()
            if not me or me.id != account_id:
                raise RuntimeError("Аккаунт изменился. Выберите канал и подтвердите отправку заново.")
            await validate_target_channel(channel_id)
            saved_message = await save_message_to_saved_messages(message)
            # Публикация от имени канала, без пометки о пересылке.
            if saved_message.media:
                await telethon.send_file(channel_id, saved_message.media,
                                         caption=saved_message.message or "",
                                         formatting_entities=saved_message.entities or [])
            else:
                await telethon.send_message(channel_id, saved_message.message or "",
                                            formatting_entities=saved_message.entities or [], link_preview=False)
        groups = [row for row in groups if row["chat_id"] != channel_id]

        group_ok = 0
        group_fail = 0
        group_errors = []

        for row in groups:
            chat_id = row["chat_id"]

            try:
                async with telethon_lock:
                    await forward_saved_to_group(
                        chat_id,
                        saved_message,
                    )

                group_ok += 1

            except Exception as e:
                group_fail += 1
                group_errors.append(
                    f"{chat_id}: {type(e).__name__}: {e}"
                )
                logger.exception(
                    "Ошибка отправки в группу %s",
                    chat_id,
                )

            await asyncio.sleep(GROUP_SEND_DELAY)

        return {
            "group_ok": group_ok,
            "group_fail": group_fail,
            "channel_ok": True,
            "group_errors": group_errors,
        }


# ============================================================
# ОБЩИЕ КОМАНДЫ
# ============================================================

@router.message(CommandStart())
async def start_handler(message: Message, state: FSMContext):
    if is_admin(message.from_user.id):
        await stop_qr_login()
    await state.clear()

    if is_admin(message.from_user.id):
        await message.answer(
            "👋 Админ-панель открыта.\n\n"
            "Через неё можно подключить Telegram-аккаунт, "
            "выбрать канал, добавить группы и отправить сообщение.",
            reply_markup=main_keyboard(),
        )
    else:
        await message.answer("Этот бот доступен только администратору.")


@router.message(Command("menu"))
async def menu_handler(message: Message, state: FSMContext):
    if not is_admin(message.from_user.id):
        return

    await stop_qr_login()
    await state.clear()
    await message.answer(
        "⚙️ Главное меню:",
        reply_markup=main_keyboard(),
    )


# ============================================================
# ВЫБОР КАНАЛА (ОТДЕЛЬНО ДЛЯ КАЖДОГО ПОДКЛЮЧЁННОГО АККАУНТА)
# ============================================================

def can_post_to_channel(entity):
    return isinstance(entity, types.Channel) and bool(entity.broadcast) and (
        bool(entity.creator) or bool(getattr(entity.admin_rights, "post_messages", False)))


async def validate_target_channel(reference):
    entity = await telethon.get_entity(reference)
    if not can_post_to_channel(entity):
        raise ValueError("Нужен канал, где подключённый аккаунт может публиковать сообщения.")
    return entity


@router.callback_query(F.data == "choose_channel")
async def choose_channel_callback(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    await callback.answer()
    if broadcast_lock.locked():
        await callback.message.answer("Дождитесь завершения отправки.")
        return
    try:
        async with telethon_lock:
            await ensure_telethon_connected()
            if not await telethon.is_user_authorized():
                raise ValueError("Сначала подключите аккаунт.")
            me = await telethon.get_me()
            current = get_target_channel(me.id)
            channels = []
            async for dialog in telethon.iter_dialogs():
                if can_post_to_channel(dialog.entity):
                    channels.append({"id": dialog.id, "title": dialog.title})
        await state.set_state(ChannelStates.waiting_channel)
        await state.update_data(channel_choices=channels, channel_account_id=me.id)
        text = "📢 Выберите канал из списка или отправьте его @username, ссылку t.me/username или ID -100… ."
        if current:
            text += f"\nСейчас выбран: {current['title']} ({current['chat_id']})."
        await callback.message.answer(text, reply_markup=channel_choices_keyboard(channels, 0))
    except Exception as exc:
        await callback.message.answer(f"❌ {exc}", reply_markup=main_keyboard())


def channel_choices_keyboard(channels, page):
    start = page * 8
    rows = [[InlineKeyboardButton(text=c["title"][:60], callback_data=f"channel_pick:{c['id']}")]
            for c in channels[start:start+8]]
    nav = []
    if page:
        nav.append(InlineKeyboardButton(text="⬅️", callback_data=f"channel_page:{page-1}"))
    if start + 8 < len(channels):
        nav.append(InlineKeyboardButton(text="➡️", callback_data=f"channel_page:{page+1}"))
    if nav:
        rows.append(nav)
    rows.append([InlineKeyboardButton(text="Отмена", callback_data="cancel")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def store_channel_choice(reference, state):
    data = await state.get_data()
    async with telethon_lock:
        await ensure_telethon_connected()
        me = await telethon.get_me()
        if not me or me.id != data.get("channel_account_id"):
            raise ValueError("Аккаунт изменился. Откройте выбор канала заново.")
        entity = await validate_target_channel(reference)
        set_target_channel(me.id, utils.get_peer_id(entity), entity.title)
    await state.clear()
    return entity


@router.callback_query(ChannelStates.waiting_channel, F.data.startswith("channel_page:"))
async def channel_page_callback(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    await callback.answer()
    data = await state.get_data()
    channels = data.get("channel_choices", [])
    page = max(0, min(int(callback.data.split(":")[1]), max(0, (len(channels)-1)//8)))
    await callback.message.edit_reply_markup(reply_markup=channel_choices_keyboard(channels, page))


@router.callback_query(ChannelStates.waiting_channel, F.data.startswith("channel_pick:"))
async def channel_pick_callback(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    await callback.answer()
    try:
        entity = await store_channel_choice(int(callback.data.split(":")[1]), state)
        await callback.message.answer(f"✅ Выбран канал: {entity.title}", reply_markup=main_keyboard())
    except Exception as exc:
        await callback.message.answer(f"❌ {exc}")


@router.message(ChannelStates.waiting_channel)
async def channel_input_handler(message: Message, state: FSMContext):
    if not is_admin(message.from_user.id):
        return
    reference = (message.text or "").strip()
    if not reference:
        await message.answer("Отправьте @username, ссылку или ID канала.")
        return
    try:
        entity = await store_channel_choice(int(reference) if reference.lstrip("-").isdigit() else reference, state)
        await message.answer(f"✅ Выбран канал: {entity.title}", reply_markup=main_keyboard())
    except Exception as exc:
        await message.answer(f"❌ {exc}")


# ============================================================
# ВЫГРУЗКА ССЫЛОК НА ДОБАВЛЕННЫЕ ЧАТЫ
# ============================================================

async def resolve_export_link(chat_id: int):
    """Только чтение: не создаёт и не отзывает приглашения."""
    entity = await telethon.get_entity(chat_id)
    if isinstance(entity, types.Chat) and entity.migrated_to:
        entity = await telethon.get_entity(entity.migrated_to)
    if not isinstance(entity, (types.Chat, types.Channel)):
        return None, "ID не относится к доступной группе или каналу"
    username = getattr(entity, "username", None)
    if not username:
        username = next((u.username for u in
                         (getattr(entity, "usernames", None) or [])
                         if u.active), None)
    if username:
        return f"https://t.me/{username}", None
    if isinstance(entity, types.Channel):
        full = await telethon(functions.channels.GetFullChannelRequest(entity))
    else:
        full = await telethon(functions.messages.GetFullChatRequest(entity.id))
    invite = getattr(full.full_chat, "exported_invite", None)
    link = getattr(invite, "link", None)
    expires = getattr(invite, "expire_date", None)
    expired = expires is not None and expires.timestamp() <= time.time()
    limit = getattr(invite, "usage_limit", None)
    exhausted = limit is not None and (getattr(invite, "usage", None) or 0) >= limit
    if link and not getattr(invite, "revoked", False) and not expired and not exhausted:
        return link, None
    return None, "Закрытый чат: действующая ссылка-приглашение недоступна аккаунту"


async def send_chat_links_export(message: Message):
    if export_lock.locked():
        await message.answer("⏳ Выгрузка уже выполняется.")
        return
    async with export_lock:
        groups = get_groups()
        if not groups:
            await message.answer("ℹ️ Список добавленных чатов пуст.", reply_markup=main_keyboard())
            return
        async with telethon_lock:
            authorized = await telethon_authorized()
        if not authorized:
            await message.answer("Сначала подключите Telethon-аккаунт.", reply_markup=main_keyboard())
            return
        await message.answer(f"⏳ Собираю ссылки на добавленные чаты: {len(groups)}.")
        links, report = [], []
        found = 0
        flood_reason = None
        for row in groups:
            chat_id = row["chat_id"]
            title = " ".join((row["title"] or str(chat_id)).split())
            link, reason = None, flood_reason
            if not flood_reason:
                try:
                    async with telethon_lock:
                        link, reason = await asyncio.wait_for(resolve_export_link(chat_id), timeout=45)
                except FloodWaitError as exc:
                    flood_reason = reason = f"Лимит Telegram: повторите выгрузку через {exc.seconds} сек."
                except asyncio.TimeoutError:
                    reason = "Telegram не ответил за 45 секунд; повторите выгрузку позже"
                except Exception as exc:
                    reason = f"Не удалось получить ссылку ({type(exc).__name__})"
                    logger.warning("Ошибка выгрузки ссылки для %s: %s", chat_id, type(exc).__name__)
                await asyncio.sleep(0.3)
            if link:
                links.append(link)
                found += 1
            report.append(f"{title} | ID: {chat_id}\n{link or reason}\n")
        # Один файл содержит только ссылки; второй сохраняет соответствие чатам и ошибки.
        if links:
            await message.answer_document(
                BufferedInputFile(("\n".join(dict.fromkeys(links)) + "\n").encode("utf-8"),
                                  filename="chat_links.txt"),
                caption=f"✅ Ссылки получены для {found} из {len(groups)} чатов. Дубликаты удалены.",
            )
        await message.answer_document(
            BufferedInputFile(("\n".join(report)).encode("utf-8"), filename="chat_links_report.txt"),
            caption=f"📋 Отчёт по всем чатам. Без ссылки: {len(groups) - found}.",
            reply_markup=main_keyboard(),
        )


def export_keyboard():
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="🔗 Ссылками", callback_data="export_links_run"),
         InlineKeyboardButton(text="📁 Папкой", callback_data="export_folder_run")],
        [InlineKeyboardButton(text="⬅️ Главное меню", callback_data="cancel")],
    ])


EXPORT_PROMPT = (
    "📥 Как выгрузить добавленные чаты?\n\n"
    "🔗 Ссылками — TXT со ссылками и отчётом.\n"
    "📁 Папкой — папка «выгрузка» в подключённом аккаунте и ссылка на неё.\n\n"
    "Telegram ограничивает число чатов и общих папок. Закрытые чаты без права "
    "управления приглашениями не войдут в ссылку. При публикации обычных групп "
    "Telegram может преобразовать их в супергруппы."
)


def export_folder_id(account_id, new_id=None):
    with db_connect() as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS export_folders (account_id INTEGER PRIMARY KEY, folder_id INTEGER NOT NULL)")
        if new_id is not None:
            conn.execute("INSERT OR REPLACE INTO export_folders VALUES (?, ?)", (account_id, new_id))
        row = conn.execute("SELECT folder_id FROM export_folders WHERE account_id=?", (account_id,)).fetchone()
        return row["folder_id"] if row else None


def folder_error(exc):
    code = getattr(exc, "message", "")
    if isinstance(exc, FloodWaitError):
        return f"Лимит запросов Telegram. Повторите через {exc.seconds} сек."
    if code in {"FILTER_INCLUDE_TOO_MUCH", "PEERS_TOO_MUCH"}:
        return "Превышен лимит чатов в одной папке Telegram. Уменьшите список добавленных чатов."
    if code in {"FILTERS_TOO_MUCH", "CHATLISTS_TOO_MUCH", "INVITES_TOO_MUCH"}:
        return "Достигнут лимит папок или ссылок Telegram. Освободите место в настройках папок аккаунта."
    if code in {"CHAT_ADMIN_REQUIRED", "CHANNEL_PRIVATE"}:
        return "Telegram отклонил доступ или права приглашения в один из чатов. Проверьте права аккаунта."
    return f"{type(exc).__name__}: {code or 'не удалось выполнить запрос; повторите позже'}"


async def build_folder_export(groups):
    # Вызывается под telethon_lock: выход/смена аккаунта не прервёт операцию.
    await ensure_telethon_connected()
    if not await telethon.is_user_authorized():
        raise RuntimeError("Сначала подключите Telethon-аккаунт.")
    me = await telethon.get_me()
    peers, shared, report, seen = [], [], [], set()
    for row in groups:
        label = f"{' '.join((row['title'] or '').split())} | ID: {row['chat_id']}"
        try:
            entity = await telethon.get_entity(row["chat_id"])
            if isinstance(entity, types.Chat) and entity.migrated_to:
                entity = await telethon.get_entity(entity.migrated_to)
            if not isinstance(entity, (types.Chat, types.Channel)):
                raise ValueError("Чат недоступен или не является группой/каналом")
            peer = await telethon.get_input_entity(entity)
            peer_id = utils.get_peer_id(peer)
            if peer_id in seen:
                report.append(f"{label}: дубликат после переноса группы")
                continue
            seen.add(peer_id)
            peers.append(peer)
            public = bool(getattr(entity, "username", None)) or any(
                u.active for u in (getattr(entity, "usernames", None) or []))
            rights = getattr(entity, "admin_rights", None)
            may_share = public or getattr(entity, "creator", False) or getattr(rights, "invite_users", False)
            if may_share:
                shared.append(peer)
                report.append(f"{label}: в папке и выбран для ссылки")
            else:
                report.append(f"{label}: только в папке, нет права управления приглашениями")
        except FloodWaitError:
            raise
        except Exception as exc:
            report.append(f"{label}: не добавлен ({type(exc).__name__})")
        await asyncio.sleep(0.3)
    if not peers:
        return None, 0, 0, report, "Нет доступных чатов для создания папки."
    response = await telethon(functions.messages.GetDialogFiltersRequest())
    filters = response.filters
    saved_id = export_folder_id(me.id)
    previous = next((f for f in filters if getattr(f, "id", None) == saved_id
                     and getattr(getattr(f, "title", None), "text", getattr(f, "title", None)) == "выгрузка"), None)
    used = {getattr(f, "id", 0) for f in filters}
    folder_id = previous.id if previous else next(i for i in range(2, 256) if i not in used)
    title = types.TextWithEntities(text="выгрузка", entities=[])
    if isinstance(previous, types.DialogFilterChatlist):
        folder = types.DialogFilterChatlist(id=folder_id, title=title, pinned_peers=[], include_peers=peers,
                                            has_my_invites=previous.has_my_invites)
    else:
        folder = types.DialogFilter(id=folder_id, title=title, pinned_peers=[], include_peers=peers, exclude_peers=[])
    await telethon(functions.messages.UpdateDialogFilterRequest(id=folder_id, filter=folder))
    export_folder_id(me.id, folder_id)
    if not shared:
        return None, len(peers), 0, report, "Папка создана, но ни один чат нельзя включить в общую ссылку."
    chatlist = types.InputChatlistDialogFilter(filter_id=folder_id)
    try:
        existing = await telethon(functions.chatlists.GetExportedInvitesRequest(chatlist=chatlist)) if isinstance(previous, types.DialogFilterChatlist) else None
        invite = next((i for i in existing.invites if i.title == "выгрузка"), None) if existing else None
        if invite:
            result = await telethon(functions.chatlists.EditExportedInviteRequest(
                chatlist=chatlist, slug=invite.url.rstrip("/").rsplit("/", 1)[-1],
                title="выгрузка", peers=shared))
            url = result.url
            shared_count = len(result.peers)
        else:
            result = await telethon(functions.chatlists.ExportChatlistInviteRequest(
                chatlist=chatlist, title="выгрузка", peers=shared))
            url = result.invite.url
            shared_count = len(result.invite.peers)
        return url, len(peers), shared_count, report, None
    except Exception as exc:
        return None, len(peers), 0, report, "Папка сохранена, но ссылка не получена: " + folder_error(exc)


async def send_folder_export(message: Message):
    if export_lock.locked():
        await message.answer("⏳ Выгрузка уже выполняется.")
        return
    async with export_lock:
        groups = get_groups()
        if not groups:
            await message.answer("ℹ️ Нет добавленных чатов.", reply_markup=main_keyboard())
            return
        await message.answer(f"⏳ Создаю папку «выгрузка». Чатов в базе: {len(groups)}.")
        try:
            async with telethon_lock:
                url, count, shared_count, report, error = await build_folder_export(groups)
            if url:
                await message.answer(
                    f"📁 Папка «выгрузка» готова.\nЧатов в папке: {count}. В ссылке: {shared_count}.\n\n{url}",
                    reply_markup=main_keyboard())
            else:
                await message.answer(error, reply_markup=main_keyboard())
            await message.answer_document(BufferedInputFile(
                ("\n".join(report) + "\n").encode("utf-8"), filename="folder_export_report.txt"),
                caption="Отчёт по составу папки и доступности чатов для общей ссылки.")
        except Exception as exc:
            logger.exception("Ошибка выгрузки папки")
            text = str(exc) if isinstance(exc, RuntimeError) else folder_error(exc)
            await message.answer("❌ " + text, reply_markup=main_keyboard())


@router.message(Command("export_chats"))
async def export_chat_links_command(message: Message):
    if not message.from_user or not is_admin(message.from_user.id):
        return
    if message.chat.type != "private":
        await message.answer("Для выгрузки откройте личный чат с ботом.")
        return
    await message.answer(EXPORT_PROMPT, reply_markup=export_keyboard())


@router.callback_query(F.data.in_({"export_chat_links", "export_links_run", "export_folder_run"}))
async def export_chat_links_callback(callback: CallbackQuery):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    if not isinstance(callback.message, Message) or callback.message.chat.type != "private":
        await callback.answer("Откройте личный чат с ботом.", show_alert=True)
        return
    await callback.answer()
    if callback.data == "export_chat_links":
        await callback.message.answer(EXPORT_PROMPT, reply_markup=export_keyboard())
    elif callback.data == "export_folder_run":
        await send_folder_export(callback.message)
    else:
        await send_chat_links_export(callback.message)


# ============================================================
# ОТМЕНА
# ============================================================

@router.callback_query(F.data == "cancel")
async def cancel_callback(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    await callback.answer()
    await stop_qr_login()
    await state.clear()
    await callback.message.answer(
        "❌ Действие отменено.",
        reply_markup=main_keyboard(),
    )



# ============================================================
# СТАТИСТИКА
# ============================================================

@router.callback_query(F.data == "stats")
async def stats_callback(callback: CallbackQuery):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    groups_count = stats()

    await callback.message.edit_text(
        "📊 Статистика\n\n"
        f"💬 Добавленных групп: {groups_count}",
        reply_markup=main_keyboard(),
    )

    await callback.answer()


# ============================================================
# TELETHON LOGIN
# ============================================================


# Встроенный генератор QR: Segno 1.6.6 (BSD-3-Clause).
# https://github.com/heuer/segno
# Copyright (c) 2016 - 2025, Lars Heuer
# All rights reserved.
# 
# Redistribution and use in source and binary forms, with or without modification,
# are permitted provided that the following conditions are met:
# 
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
# 
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
# 
# 3. Neither the name of the copyright holder nor the names of its contributors
#    may be used to endorse or promote products derived from this software
#    without specific prior written permission.
# 
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
_QR_ENCODER_ARCHIVE = (
    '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'
    'TUCqoLJdk5quqrIu3KsLb1XrdVLJJT4bS1dpwHtTTubnkSqDsEiUCGqONoZxhhmheKtchdbnl8Ct4EhUKhMaEa9zj3WlS6twUW3l'
    'UF2T0RRQvKESI5dWrNQLHo3OsJZenppbpUv3CTllFyk50TrXtorWZ1thXPhHVqEjSyf9ZSHxvuNunoyeIPinXeuOuDC+SM5N2rZ6'
    'DrhLutMLi9YUUQpzqSV2HMa+TlhJ0cykRzXXRo/H3KnN1xgbXU/x0jjVTF7hNbF4IgDPb7IQWcdTfUuMLoPuq6LomV2aCSaVBqE3'
    'QE3DUi0qhXRTIVhEkm/cwbjvwusBuXrlm53qKpc+EKd8SZv2sR9xuev8GqT7BEiYZrlv5s74yPMawfNAHF3DBMTFaeEn4pG/s11l'
    'dr6iin9BLyOYuIBK7AQ0ifR3XUHUQ2rRUBSVbqoxMHUnteDoVaJ0kkRZcWVWmgMDdsq5ZnKF7ocG5IPiS69H5Lxk3lmarFd7vXrG'
    '6m18X4NRm3v4z/ePhj/0a+7IYm7bA4R88FJnXlVxq3rgaiQet+BVbRVixwunxL6W7UROb9772b37/Ret/hZU5N464PIz4vgLXZzK'
    'p4tY/p6o0rwelXRT+BsJcKwPMJMTa90PLXbozhrMFLvC33ti54u+rcQY+piuIg2w9K8SDodzEwZS0PBihQBe48x9LJoBYg5PhqB+'
    'WdCNkFw/rQLc79hrajTKoiTP6Pp6z5F3ePfWyJtGsNj5CuPMmidFfJDPMvX6fu3bH6PYuk1dXdGxrvS6JWTNfa0gQTVRTElzrz9W'
    'l2+Wcj1tGYQvqLup6WLFaO4ysLrx2cDE8VpVfdXtasWA1e87qPZrbgKtpQvucHHpcudC58Lw0laiq2PA5i2yMo0hSYegZlbxWFAf'
    'b9fLiUztPp9uPXnOt9nqR0/5mGxoRS1AWeXpeorX3862+OZrvAoCXuTEXz6I5wzLsH9+aZXyHLaB3Nre3dreUYD5no/6d3b5nYJI'
    'Vq4ox6m4oj3TiwJpZTMai12w8tO3rVl3XnPSdO1+IqeCquo8ipnBf7WK0evrGmyXz703qpa/iaH6ugIqczeoNhmvlzI1JYI5hNzE'
    '9Xrm90QULCezQCRgBA1FgtowTt4HQ3Hwx0c75v2l4CvFXYGMl16LpyAIcQbCTAs6j9gc5qOkC2ZJPgpnVwAKXvBTtHK8nl+6+B1v'
    '+1PvPRVbOzW3Na5zhvD9UL34g/j3orf18/Zwe3f2y9bPO/S7Bw/xJfXO8Ieq3m2igc8T6IEEjvsNBEHaxwNLcmjq66VONs3eTr9W'
    'mvA1jqp/JlfcV5JhQ4sVNUST6HjWrjQou79BA5liVAi/0WozrED1hd0hKm2i8KXXvt/+QSF8gy7vbqzLez8jvF964H7/f1BLAwQU'
    'AAAACADamEtdq6IgCNkhAACdhQAACQAAAGNvbnN0cy5wee1963IbOZbmfz1FRtVOWJyRZdyR6ejpCElmWeqSZFuSa7p6ZkOdTCZt'
    'jiVSTVJV5e1wxD7EPuE+yeKcA+QVFNOe6V9bjrBpIgGc+3cOkMjk93vfJyfLh8+r+YePm2S/GCWCcZM8dx9CJc+fJ+f5ap2clo/l'
    'yvU8urtLsOc6WZXrcvVLOT3c+95dOJ8X5WJdvkyOr1+FL+7Cd9999x97J8vFepMvNuvDvb2zxaZcLfK75H45fbwrD5OL/HNSfMwX'
    'H8rk1/nm4/Jxk8weV5uP5Sr5NV8t5osPhzDL3my1vE+K5d1dWWzmbsJkfv+wXG2SRX5fTjePD3fl3t7R+dvTo8v3F+Ors5Pbk9Oj'
    'q+vkX5PJ6hnjQiptbJodHZ+8Gv/w+vTsTz+eX1y+efvu6vrm/U//9uef/5L8j3/65395fvji5bM9J87Z9ZsXZ+OThKeMqZdOI3p/'
    'PAJt3OSTuzIRyf/93/8nuVhOy2S+mM6LfLN0SpotV8m7K6dN17z/kDuJhBztXbx5Nb71TDl22G+cmprMYrug9uubq/cnN++vxq9u'
    'j96+HV++wouSLh7/fDPG74q+j0/O8Kulrz8eXf6JGlInxGm++F/zZL5OFstN8pA7ZS1nbcmSfDFN7h/Xm2RSJuUCZJsmk8+JU3/y'
    '6MyblL893M2L+ebuMxFwHP+FCLwCNV3Mi9WyktmNWCfT+WxWrsrFBizcVM8/QKs3b24vzk6u3L/w7cKp6+zytePu73uJ+9NU/EvH'
    'MTuom5vKh2u8cQ10DG2i0YaKhUZ5sPcFJL9ybuic9vEuX3W0sF1sITPFndhCdMR+TkKDMWLSry7c3CQ6t7XoV+OTm6+Rnz8hv4jI'
    'L2PyG0XyXy43LthvPjoQSH4pV2sMyeBJxfLeuRsI9zL5iS4mPPljcqHgHwn/CPiH7/00vro+e3N56644p6q/Svf1eeOygO+i/s7h'
    'u9zbI/Gr5o4Gnl3wZ46DatCBbxXNVhFaZbNVhlbVbFVo/RZRgBiEn/21g6Nyuh9l6fCX/O6xXO+PRqOt8OLaySE4BcJ4tXLGL5ar'
    'FUFeclf+Ut5tC4315/vJ8m7t/UTr0d746urN1e35+Kfx+e2545K3Wi5Q4c2Wd65FtlpOXYvYazXVIdfRda3ll8nfL5cLZ3r25aB9'
    'SbhLLa5eJt4mrT8tNl8mojuN7E8jd0+jutOo/jR69zRmR5d3LxP7Bd3EJZqj9+c3GE+348uTN69IX8/m6+XzNNXZc/5sDwOrdXX9'
    'cT7b3P7nfP1sD9G2dfHDREguXIqKRvyzxeN9uZoXzmWbwe9dOb97cHm23aOJA77b5POmDJeBdd/8KV/85zy0I9f+wkfIMuECcozS'
    'k056HJ67ni2lhzjrtF/49ned9ne+/bTTfkq4/FSSsYfyUCTj3zblYurS3IljfOHiCSuSh1W5yTHI9l1KHRGI+2zDRjjvHz5uNg/r'
    'ly9erDer5adyXazmk/LQQd2LcvHCDTr8uLm/+6PrCDmZ/lyVmAoLVwk5BuAPtD4Pf1wrwz/U9wEqKlclYfadlrP88W7jknKxnBJn'
    '6+JjeV+GQTwy6PX5WX8AJP08cXafuHzu/k9AsfwwLyE31X+g+oJKbJUXTiHrhCWbpYMi6wDdFWHJfOrIOOC5g2ZXp61h4tYEQfFG'
    'mcQFdpbx5Ozqp2S//Nvj3MEflARu6NHl9VnyZ3moRpjvaoKtubhIobPQejt5glRf0yQUUEE7AiY5WiQN2gWYdIMA66YAI5HyD6q6'
    'E1To/OBxtXi+WT4HZbIWU6C04jA520BN9aSREJmxFTQ5e7xz9VNzJkiQd3NXEpPWNx/dhFAiT/MV1NPEmWwqlcRzxfhmvkgwkifl'
    'xmXhw6SSWfX6i1h/EfrrXn8Z6y9Df9Prr2L9Vehve/019X9x4lYbd66urAaGIWlviPFDjlw5ERmQ9QZYP+D1qiw/dftz1uuf+v6n'
    '5WRV/tobwHsDspjQOvQXfaOx2AATBkSs7M384uZjPu8xpCjuae0VGvum5FFb2mT/OL9zcZRcze9HYXTfsDxq2TTZPylhdDWyb2Ku'
    'YyOzMKBvYG6iTs3CiCwir0AzXkOiTP50dp3swz9/Tlx76oJ+Uf7mqs1/SapGHvgVaM1/cxXU8te1wxgdTCNAssVm5eBl/LhaPpTV'
    'CNEZwZPgvKGH7PQIQRfiUqhOB5OQM4frLeNxBvD5/uTaBe/+qVtpJ8uVA5EEsnIym6/Wm4o1Exl384Nz6P3rEtYQDoPuCZTyyfKX'
    'WiTbAeuXBNW0MIf+TgtV5qrqdw+z9vlkvulgGWTTCseTdeWrAq19PP+Q6GT/Jp//mi9GLu3OF7BoOKkGXNcD0Nivj5P9t1cnT3eV'
    '6AI/Lldlvuh0cNB+e3R9ffb68mJ8eQNFUFV+fI+1crHGXYNk/69/LfDr4d1y+enxwVXw9+VzkMTJMDqEPn/9qysd/ojZYlqu5x8W'
    'UHhTBVI8KGmfVRUsVHW+qKvK0aoNFhyq0wbLDd1pg8WG6bRp12Y7bca1pZ024CXrtKXAH+s0ZtDY45pBq+i2gjC8Kw0H1nmXdw7M'
    '8y73HNjnXf45CMCDBHXF64r9wG3xAPEJLbzZAgwJ0WwB3QrZbIHJRVD342bmyD2fQE0rdKMRdCMCu/m6mEMRKwKnk/kH4FwEHj9M'
    'XD0pkZ/sAL5+8v91PvX6+EesCJwvugVgkq9dy3PsTmPLx+L20wrcgmGV+t+7E3L9/u3bN1c341e4C3C9Zfm/D0uyg+ZauLkCbq57'
    'Gwuk0dYdg+50g6agjYXu0K3dXdCF3qP+VsTgaXBJ0pjoy3+z/m/GVxdnl0c3uBS5fH1zWlmAVsEKfcSPWx+4PHdX7Zj0Vs6yv2LW'
    '/dWv7a9kM5ArNFwdXb4e3zJ+6+ojt+4H+gHG3bfDw8R1b/fl7NblE7fab/Z1lYvrK0ynr7C3isFeQbOvyyqur2K7dzck6vayWo+4'
    'fLJ2Wm5kkGL56CrjSvFb9A77u7cnb947iD+7fHV2ErNAOwb+Xq3cI4qqgbLfAbVTw2O/A6rEdVAHHWu2LNm8KsGwLQuaL1ujbQfj'
    '2S6++S6+HaOdP02+ZZtv1eZbf+mF+A5+0138ml38mh6/29jfwa8Hk/8qw2wXw+JrGJZthtWXPpr94xn+siNVJeZQHTqEOJ5v3NLV'
    'pb57WFZDPfWrq1jdfxYe5HzISllDgO1AAG1JNDcfYGtgvnhwi3K3rs6TIn/Ii/nmcxMK9q5/vjh+c357cvT26OTs5uf4TmRzs47w'
    'uPojovuTe1v29c6dIdhBZENQRvcnn5gmVbFpTBrbn3xiGu5qk/40nFytsyOZBlE5yt/bhNUiNlWfwDtwHdVtPXUZKShBRAkIGyMg'
    'hIoRsCZCwDHjKcgoBUXG6dpGx7QR4eYUKs9AQUUpmCgFHdW3TGNKEmmgoKMUUqMOYo4RM4PKYlqSlReZuKEZTtahEKHrKBiWRiio'
    'ypVsnIJQEQpZFtOSjbqSriydbnFWNGrPWWW3Ffw+ZREKprJDFqeQahOhoHqtGA691lOItyrg2MtYPPAsJoMVaYRCXzJHIbOhXuA8'
    'SkHHKAgW0xKn4OlGHK8AkosoicywCAkpWISE6bkFBrUJyY3LGAmpECK6JIyNSZHpiJ5AtkBCRUmYWEiILCaF6IcPkNC1LXSMhOJp'
    'RAoZVZSQJmYLm1aKMlESlkfMLU1PfUDCsAgJOO4RSNgYCU3A3L2rxmJRITIZiQrRMHcaJWFNxBZKs4gUss8OkHB9A4ksRsLImNNq'
    'xiNSSB2zhcseAT5ENLidQ0Wk0FJHnFYSQnVhnFUoK6LRbVUMoXTfCSBTsCyiKOlwOpCIRnfKYkBuRMzcSisVIaFliAsRje7UxpDc'
    '9FWC+Y5HoltaXhUe0ejOZAwGrYwpSssYCcVrEtHo5rDtfNDLqYxFpNA2piglK6cVJk4CobZLQmURWxgWSxfKVpWBiEY358haN2+z'
    'GIAYZSJS6BpARDS6ucDaoEui7ztAIjMRpNV1BSWi0c0li5DgjAMcdasPEQNzF/JVocniJNA/eySyVPVJRKNbO2MGEtHo5ipmC86x'
    'Au1WOCJmCyNVsIWMRjfXvcl8EZX2SfRzIZCwtRTR6OZGm4gt+hZ6B2EaM7etS3IZjW7uACRGImV9RTn7xEjUtaCMR3eqYh6lMPZ6'
    'tSC6VJdEWpOIR3emoJ7pkiA46pFIpeiRSFW1CJXR6BYsqiidReKCc8X6UqQ1gMg0XtIabvokTMojJATrtkJJy6t8IaPR7fAji5Cw'
    'NuK0rrTUERK2KtVUvDCXJmbu1NiILWQvWk59OvjS2TvpnPxL7NftnQhd752Y/9LeCRwl3LvatnPy7Mr+puDmzt+7JVhfzgrsYZDO'
    'IoOyvv61aQyyNjKIdxPdaWP3AkZlMVK4k9BfvzSGcRkbhzVZd1xWj8vi6nhasiyuDm4iUZU2RkX1ISKqr+MEhkUVImWfRW6bw+IK'
    'wVK7a2lTm5rz30SMzUisKdYcFdUjj6i/oRI3LKrJqE5Ei1xUl1JFvCRtCRdVpopIJ6Rojotrs4cap2iZeqCMa/Np/3KjotoUEUzl'
    'TDXHRdUpIzbnhjXHRdWpIkHXUouMq1OnkXFpi15cnWnE7qpJUG9RjFFP+4veopgYoyxtjosqRkeCr15u4bioYmzEELLpn3qLYngs'
    'nWrd0MwWXO+VGGj6tDkuqhkVSwiNjMC3oLuJuIxkrXFRzfQKulPkoTlui2ZiQUEl/qAb8Vn8JHaVbefrzbyI3RmW6Wj3yf90+OyN'
    'ZwBENtobwyMj9aMv+8/GJ88O8Pzv7eRuWXxaw4HP281yk9/h/6ASeDbac+NOnjqxvT8+2ecHcGdSjg5GA45v+wHcmUe7Eb3KqXFd'
    'RWaU22e07i9/akrXIYtMqbZOCb7HzRNTYgdgc/cR7+YIVnPRuuO0hQvnjzx7igsT2NzbQRw6yt5Mp60ODRWJ3cxBgpTqCeagg0gH'
    'MIcdxRPMqWCN+rbOLu4seNlTbgYdlNrFnYM8qcGBtnEXOjRiQO3mjgNGpWwbe25S7TpIMYA96CjIDDH+QLW6ZVo9gD2Jvpo+wZ9x'
    'IaXkEPVJN5WGeegrmXLLsNP2MN4eJkaj+o7VkzK4EalzaLNVAgXcO9XYXRL4jpEoPG130LWG7W7uMpcT7ZPcZU5oPkS/goAooXFe'
    '3U/rF/pl5LSJjzCGs4zqu2m7JHDZ0omxXX8NVwFXTitTGg7UR7vVDizVwxRHK+wUzEvSGqYrwbIBginAyidQ1UvmFK2dFaWpaGmw'
    'md0tmfSoHUxmEWB2m8xgDLSGyUoyuHk4NCY8v6mbwWxVae2LJqNYT1rI+bSYpo6bYAmAIrZDTFNHU2MYAEbjDuaTYiJyOS5TvsuA'
    '0AmyBKtUmkI9w3cbEDG3toSG/Cl3SCbbBkz7BhQDfBMq1ExUyuFY2cgdJjTf7KkQCsLrB0zjqAm+Q1BIDG1M8hYdNW7f7jQh4hjb'
    'CS9pJUvwTo82T4uWVu5Y8agHiMY7iUn1EhPflfxhNNDiwcV5A3F2RyICHA10kxgNALdDVs7biKMHIk41TrTHNTx2VykBcrIMgKaW'
    'Fcr7NN0hai1bJSq4n9ghquunFZVDCXmiBrPqr5TU9iU1AyQVmNdrSYWzdbYLXh0dK8H9aJz7r8W422VU/W34KsnTK+eTFONNgLVD'
    '6kPto9NbB++ZQcG4A3FZJV6VTECQXUjE25ALwg/CXNGGIm77WJQOMCzQ5gErsJ5A8/Id0mbtzKkGZk7gsiXtNwqb9YXNhoATBmnN'
    'M8dJuRrtrIbCiirxIWU5+vVuaX1aqaA4ReGfljbrlLCmV8MKNkDab3Rk6RdAvA4j2LHfCVC8g1B6KELpdl2EeyTtwkgMKYxwTKP0'
    '9KnI7opbW8l38HXOawY6L3prI0n5YgM4a5w82VkeoUuE7Azj0Se4GCBfwKWn5bNt+4HbDTKgrAv2eo9lSB0UoKZyUI1rL7G7VvDI'
    'SnzCd9BpOqBYaAmohnqo6WQW1cssYldtBN3R6tw2PDSFhnR3idtMoyjvoDzKv9WgrO2wou+wu6ojEAxX76wRkKHu3Vn2tswrB5q3'
    '475QsQySFjruqBvErhKJs0YyqRYwiGrbNywuanhoFg5qYOEA99y/BY6kbFtX9a1rB1g3xGplXS2xLtwhLWj7W4pCEFaidKReU1l7'
    '97KmaV3QWte66ZDSoRm7ZO5BwSvb4oqh8qq2N0v+FfV+U14Y2JV3V6lkmxtFVbaxQ7IpbJw15bVDsaptXmmHmjfrmNf0xJVsQBnc'
    'XraywetWDN4mWrGhyahTLYmh5ZLoLHNgYFfinbdfeit1OVhi0UYrkQ2EK0DHVjb6Vnn7ASx33tGxTXm/bh2HETtoIcc6ITu4AO74'
    'sIxYVH6VhF+399IoKEjioUtXsH3LpNk3gpSKRK36ah823y7xUBsr9W27MLqzBOC9nCt33roS3YrZDq6YYWwTpQAlB6GUzL6xZO4W'
    'VaqfhqQZUDK3BOZqsMSmLbAcukZQpiMwGypwW17TXyJIOySGv7Ws6hSRfGgVqbJvFVjtjuF0yCKwKTBPB0vMZVtiKYZKnH6jT6uO'
    'jYFiV+Kd9+DYt68DYb3fdGo71KflN66McCem6dS2J7DaVVxBTqjkq2Ea9zJ27R/zzlIQatlhsNWtngfDVlfiPmz9fjb497PBv58N'
    '/v1s8O9ng38/G/z/7dlgOLpLLxg8SZ4nrw55//DuZL5JivyueLzDd+lVz+2cuM5w2ven/G4+TejdfK2X9MHAdfm3R3jrXniNc8pG'
    'ez+8ubo4gncc/fAm+ddk37/HzvF/n68/JU52/MTXOlm8yH7TCmznPjnskrjP0hb4OVET+FR6luEnK0r8nGUWP/Pcvxjm++Tcz2Vt'
    'oeCaFTOJn9M8x880m8KnMWKGnxLKFvdZwJrHfWbWhLlO/VzOfZAulxOky4sS6fJsyuCTWYN8M6GRbzZlyDdL5STM9c7PJbVGupIZ'
    'pCtnEunKnBn4FGqCfAueIt+inCLfYlJOD/ZGe0290iutK+06RSiFDChukSFVClLchJMidY4CaJahQHpWoAA6n/l3czkF2AwJG5Ej'
    'I2Y6I4WlBSnQWGTcSoWC2IIj4zYLb7xzgpsp0mGyRDqsmJCispQUZyXy6RAL+eRTjXzy1BRhDqEZ0hFMIh0xM6SgXJPCVIl8Sj5F'
    'PmWZIp9yMsl7imq8c/58/MNNQ2V8lh8TD6Umb+LT4+mUzKxmyAI/Br7gP7lV5AlZxqTnWBgSacbIOQwTx0EIrkuD3HKFNzzBh6bk'
    'NG4RNSMl8OIYJeRMZqhiNuOka1aW5cx7VE6uVcxSVqn5WHKclOUFeRHLhD0m15tqMoFVFhlk5lgjy0xrTlZRuSQ/lSZPyYEzp8Qw'
    'O7cFKoSxtBTeV40lXReKWqaCrCSLqSD1H/PjjBy6zHB2mbEpciDT2UyG2aU1U+RUmmyGnEptj8mSKs3IxFIxlFqKY8HI2NrkFD65'
    '8m6RcvpPaWVeOc80szhAFIZiUhznBff+U1KEZccUDcIlYWRFOJCgoDMiJWfTRVFQWIIrh9nlzKKwQjBNTspLgi6HttI+4X1XZ69P'
    'm+4nWG4nNIMmgwkxIaMKqcioLs+S8YW2KUllMnIQYQ05iEhnZCyRsVJUjOYlGdbNSdEhiikZX0wFGV+UBTmIA0pyEMk486FVknNL'
    'wSgApJypSg2OPwoUqQsKFGnEhPzCTimYXK6fEN5lE3JumWsKADnJKQBkYShI5DRTqpq9tBRQcpYSijEmyWCMFym1CEFGZXJKRmUO'
    '+ghqdOnB2DByEGZntYOw1JDBHBJK8vLcklHZJCWjskKR8dl04nGs1OQgbJaTg3AXaPQfBwCVc3PhpKVoNxQEXOUUKPAaIEIXMzEe'
    'DBUFkzMRObdbrpFz87ygAOATKaqw58WMcgSfMgoUXpZTAtAZn5XgfjvKgFdfWwa8CmWAf8C3VwHQ48D4/vC8+Ji0HwROxah6GWOn'
    'IAgTOlU4/WT+bYzeSLbIyKqpnpAlspwylwv/KVliMpkRvhUhC09TRRYtDavRbJYJMgCbUALjXGmyhMg5WcIFAFlCZTlZVRtKw64E'
    'KCrH59aWZNW0pCqDZw4AyGKznCwxcahJWaTgZNWppEzGy6nV1VwzoSmmWTalKOdmRi0inVCUS5vNfHHACC20EoQWJjdVyAirqYgR'
    'aWGygwF+MHZ+8Ha5nm/8q5JdkfdhcQ+vnX/IN/Bi5XXlAWPvAVfLX18Uy7vH+4Xzm+VqOl/kG3qdfVHCu5j9LyTFZwv+IEd7R+fh'
    'Tcdv31xXDoHbTbDz1HxHZ7L/S/VrLB9z+F2gJJ9O5/6dz30qo2oq3KhsTCXrK4auHB5WTZL53Sb8ohpfYAtOdriy9VVFx5Eac9M+'
    'Z92Q0tnuBinY8Wo2wCZf2qJ/4JYWvUnh9GmbD67aXWATjnXGabxJ1qNPz320G91nKrqNKZzX7zHnwpX1hHRzwgXVMSGP8ENHVCM8'
    'wbET0Z1Z0RF5PKHSUdsBvpuQcxbl25/yiDDvdzm3sBb2uZtipNu4hc6mO5UIl/E0DYuqGo/44WNOXRZZYB5Pk6XbZcOzLNsFxNts'
    '2/WMnOPJ0k6o6JaDa3+n3I/AjX+13UbhPFHbp9vWCkcce26O84iqD9AyZof8cHeuI4HLI6O9p55mrXPhQAwMWfBkK/6tyiH4Z/ho'
    'r1EUdqGQduiVfJnAzV0vuM7cV45nTX2LtdABDyD7lgz64B14vM0/Cg85YLO/+ZlKfy5xwG7BkVMNlQjTcuMrBPz1k7pg+FAuyhW+'
    '7vhhefd5sbyf53e1wo68wl7HemG1cOVKl+fXy7vlvZus7D1S7N8tEhRnXeJ4Pb50ejqvX/8hvBqCFjQoCu83GzyXil6S0ROv4ZG9'
    'fWxm/vlCfKzS0H2E8NjcPixVhcjCXWpQqZAhZkQglsJccNcDr+FqSGBXjjcwwC8zQw+fVs9GOW65P7Vr6CE0DFMoXIFjqHnwZlVt'
    'QDfGVnffKAwDPLAq4DzMAG1kxfhDpxXIwxMhzoUyzyIHd8B7PYgUEOU4kks8BG3oqSzBLD3Ygs8UBLHheQs8VwbuBBJAIYqreTwL'
    'xClA4a+Q1eFXQarO0BaVcGgNvNGGAgA5fFKDkMb4m0iSSHD8B+/IwYF2jjCR4UO72p+Mrx4dwDtpeA4XdQF4hw9a4slciBJsFgQg'
    'lmAOecMHXlFL6EQ4S8AfOKW/T8bF521ARKCP70rMbEBcsKVFBqu7xHiWnAyYkR5gKHqdHNXnxOmEsx8OnKB/ABMI02QSmCXFw4Tc'
    'i55WkmnjPV9w4f/hKVl5VJ9fdjKAyi0+DY7Cg3lxErzn6Y2ABPCoF/OJEaXzj40iCxha9CwtGhHsYFA/wVngtO0+hZIIj2ygNjj3'
    'z40JOjiAysi8bGRgiiAQRGAhlgYnhbEsDJf+EUIMNRHO8LtcsFj+LX+ZjDXj1clQp2C8Y6299TAFy+BLZD1/VkUw7ilhwgOp8G43'
    'mAQ1jzcfMflI77D0xIAN98XpWS5fk8UYQvwwOChoGeMAb/8J//Bz0AiaDIM108FpQd8i6AAZBs7Q0YF4Gp6By3RwBp55c0NkUixE'
    'eYOTeHgShBSmwpFvhAbJvSOj2sBP6a6xhyV0RbKG8MqmHC29JTn6mgiQhV4rgycgBQRUxI2M3H3U4RF/EeGtSxXL+4dH+AWL1y7h'
    'LtfJ+fID/WDWGn8A7WE1vy8beQd/U5JPnUemepS8qDPYS/jRwO+T1z84fDYj+NmsvdcuNb+5vj1/87resyG3o2fZw0PvKFCKKIV2'
    'pJO9KVmGcC0LJ+8Is30gKoo1AghegVPmPS6TPqLw/iB6R+rrMPA4TeWRTyz+lBLCARZWmh4R1NWBWCVCcqAnmr3yIdAwOlMens5R'
    'IUIAImWVMdIqKKBGQ1YBFqyPTCrGILMagupQf/h6GjMnuidiYeULWoQHAWFK450NnV+GEz4syKnq5CY9WBMGpcgmug96DTyeCjNw'
    'qrVDekWJTUBzERAe4sNW1TDOgJnPO2GKby9g4Vh86hM3QnGmQlLUAcAYhSEPsWjTgMeoaCSESYRSjKVAtVTuexsID80+eaY+O0mP'
    'V1b56MIMi+bJMIAUpTJCIaMDb9KHPtYwWIKnISmHh2qw0hHwDSAaC3jpqxQQzciQpjKfjckpUl8lIBbRgz34MBOCOkoOXuKLIUZp'
    'EgCICigTEgHmIkZAgY6vw2MJkFi0pSRnuU9NBhONIChSXkwTShcsTDDLUxWIzo6A5I94C3rMEnQkAsgreuIqFCacCp+0enYfWNA+'
    'uyNQYfpGP4UY8Mm5sfwSzKsMfDOry0wT0huu8jDJeLwmg4ZnODG74dOU4Cw2C8UNtqAQIWMLGYAaEwE+nY2ljVBVIjE+ZWM1YDWt'
    'jgLc5YvNHCDPrQjwNX64goFfC3SN+Wq++XhPoHqYJBf5A/z0yab8UK7qy2t4GeB9CS/4gwWAHz2bl3fTwwCk4z+/BSD9dxID8dOX'
    'FH55iLbCJJ9R7JEglNt0cCzvxdZjBy2XtF/xpnVVoAJaQZRJQiXhN2xC8YUYAZYFlLLB9iEd2XDeC8OH6kVBSOkTqaxwGp/+1gQ0'
    'GLMh9Jj3a+aXx2D0LKAIwTviDfoWeoIIpS/6jI+ZBjQDNwANVHmm/j0DVBcikGqPc8xDNAI+Ia7kFHAeAK0HOqqD0Y1FBSOY40So'
    'gjHkqUoK0I1gwW0j+nw4+G2INCzyZb0nQvUNVTWZBzMCdIFvGvFzibAmUdUqAvFP+fUIhjRFMdbd2j+dSlmGhSeYwm9sKePzQVrV'
    'togJEIaYdvC9BJIe70bUQewWfrsCJEHlaA/2gAiUPVQDFWw4ma+tT4e+ZJUBkmjpgC6RNZIkioZJUhHSUiJC0MScgQhACRIrRYRq'
    'zHZ4VI6K3gog/JlwzI4qpN8srGMxT6Fb4rrL+DoRcQVhFfnzRsWkx1goToGkpaoF93zCFhUVrJj0jIdqrAQwUsCYacVc6hMjFqG0'
    'WsayB51d++dLMTYgTyJOQpRlVLKAxW1IkgBuuEBC3ESoQxSlJY0M9aTUhMXhsUzCWehOWBjKAfR3rCjQdXAtivHiH3DBWpzyiw25'
    'SIn/mfyzKx1pt/1kuYBfRN3Q7obfC9p8fnDF6N7Nz2/Htz+cXb4aX92+Pbq5GV9d3p77G4Jm77vvvvuPvfP5h48bB5qLabWTDhei'
    'Q18dXf3oRm6f9Q9/SFKa9lW++tSe9bCe9nr89ugKfobKTeb7X5fwQ+iwX5Ovlo+LqYdyHF/vZd0hszTfqJ6vsZ3VEZKzppS97bE+'
    'a/2pmkJvI9SRewCdm7OLs8vXNZ+iyedmfg8/5btrcJOz1nwddprTRWbzN44rVlTLMfrnb7ZN0PKO5pxdrxgwZbh3VzHV8tZfIvcE'
    't07RZKs9bYevQbPCbBdvXr0/H7s5dTDbUbJ2GnZxN4WJfAz++nFefEyWRfG4wt9tC79sl+xPHjduWQkqSC7mxWpZXRq1KN0cVfK3'
    'bOLnd6MhSPDXk8G++arMk/3SVUYuZnJ6p3HYGnYNkc1OH0hdok2NNbjoqOsfyMW792fjm9u/vLkEJXNP9Jh+39VVeU0UWNOw/wdQ'
    'SwMEFAAAAAgA2phLXRnoc23mCQAAsSMAAAgAAAB1dGlscy5wee1ZbW/bOBL+7l8xTT5E2nO8sVE0ra8u4GvcbrDNyyZugbvuQpYl'
    '2mYqiypFJXYP999vhqTebDnx3d4CvcMFgS2Rw5nhM6+kD1uH8FYka8nnCwVO4ELvpPsCjvGr9xyOj+GDL1P4iWVMIuUwikBTpiBZ'
    'yuQ9CzutQ5z4wAMWp6wPf7k9y1/0hFonOMrnsZCsdXBw8Gvro+IRV2uYZXGguIhTyFI2yyKYCQkPkiuGAvHxlxtULGQgpncsUGmn'
    '1Tq7Gt3C5dUYpiwS8RyUALVgkGTTiAcwvD7vkITWTIolEBslRJQCXyZCKggWPo/bqHbCfGVoOsUcaqHSVsvz/CjyPBiAczRnygvZ'
    'zM8i5U2FDJn0Uv6NHbVBT5mh/C1dL6cisgQtKP+OggULvnj3fsRDLw38SDOoDpaMlr6SfOUp4UU8ZukGIztL+6oQ06t3z+RUpOzI'
    'bbVaqDLsUN2xa+jZ7Wvm2iD0cMNUJtEUhKddCmYpEDk4XzPOFHwTMXO1oTTwUtzzkIWACqRoSTQR8eonvvSXoLIkYg6PVRvww4WK'
    '9D6MaRLEDB54qBbgxyEsmHZBHCPehrpjGErrRbHKtdbfem07XzioStDzUm8KngPP5byB7qkWZl4Hg3wxi1IGvQp+ZvNVyNoWkF3Q'
    'Tcz0hKTFQsFkcoloTSZtELgh+cBRwi54EVHNq4aqDYA/DFXD0KiBa3Fa62JJS4NTMOabsUvJHsVK1INIiKD1qL2sPezGEab8KdWA'
    'EQNjiH0cuGKrSvTVDaYDbtDNLTcgCY95vmFkPd5guLIIuogpvtYMZNVHmDUnksYxLc38QAn5B5tNb60P53HIA18xq7+1n49P8Rx5'
    'LkWY4ZdjwexD1+1Us0rN6n5OHmKOjENMwrHmiuk5BJGpJFPkqKjMn4F3WJ0Rj3H99eV7yqWKrXCf/gYgJKKHdKXCvipk1ngt/FRv'
    'wajVQxv0IOErFnXgViyZ1SUFh7SA20/vXfCDgCWqxmUWCV+R+ESQh2K2zVha9V8LoXVfTV5FmMarwVGN10pEUBVKExbw2ZrQqqmQ'
    'h3ollpznOn3a2E7buDV6v+CBFMWoW8972nmsQ+bpzq1FVi2WSK9+oYcdH+wXVPukVeOlfxqg6j9Y9nrcLtiesHFv1v1gcC/423cb'
    'zlvl0tGfW0HrYzYlJ+kn6z5bBf3JJzLvSEqhE/AMJnrdROcWNkdHuNdW+8akqEem9YLbjeDdchPtH8RiM6sh9poEXg/gpMRdkopQ'
    'quXMjnSwadJlliqd86ZsWz14LzBSD/6uSf9xUJT17a7B2VGRnkanqFUlPHVYqt5vkwzBo3ZWic5uhyySO2U2SoK53vBskJPh5u3T'
    'azhxn4TR0hY4+vgZHxdQogw2x3kd9AWgZlEF0Y2Oy4ZCG/B/TYk6mK4H3U1034oY+x1lMu7ELJmQRIH7032nPzXp3HFWWHvWXbcN'
    'zqqHTz3XNcGcwsOCBwsbHQn10jFtImVfMxYHGOwLITnCqvwISDeX+IW+/GLzZWqtRVgkPoZVqnzSCV2U1OoiLFI81OuHhn8p7lF6'
    'KB7ivH2OfENct79Z0odhfUvTtWK+lP46rVWjFTkJVxy1TUTKqa3Pq8fq2F/xOvV6N/V6m1qboW9cgHSmHYBvDgDFioYSV3QhVYts'
    'GcTao+a8azgeGLEAh3BRyrOyUgEPDAK0dooHiGhNtJItyYT0bFAVItHMCF5vyimRnqy6eogSPlkHSS3MhbuTfqse0pIXFqNrSqpa'
    'oWKIeBBX5IGs+vVaPCulUoThF5le5xuu6rSaPWdRaLEpoHG3yFZd0qtXG0ddUbXupvidopDHFn0FIfxsNeyizmcPdWugn9Sjnfyh'
    'iPR/u13MQ50amx+xtsb2GZ1l43Bkg08HPBkxykLrb6pMZGQfZcvDVg95PgPG6QxhUo6tbNSD5Glc5zlKtTzW9aG9I/mb3JyarBr+'
    'noj/jze0VHBsqR1vAVEJ78mkO5m4ne+tU9Mlt7+r4mp3iSIsT5HtAMp6V9gu95haLtpd9IszBwNKDsp2Slurqm1Ua6sjfOScu1cz'
    'aDtJSmcD+IzB9ht2dHpRudyTfjwvOj7zhtT62zk2HNp5W5lLb2/O5+1lTT2yCKckWOVd6R4KjT/z38gOJ9Slcewxquf+cg/lQr0f'
    '4+T65qhDN0ZeHhiOuUZy5Oe7ku0dsjWb0FwRC5tSzI3JHalZwcN1a8k81ancsCV/zdc25T7SdCun5ddA/125bbygrNUkTVptQmxY'
    'mWTFEU6jpVuhH7E1IiPalkjzs8Ikyy+pyuWJ7pCciH8xFzEzPIuietg+ofgYAxzVm8dLQ2rGgKmgY+zkS+KVUhec8XRBXtChzKz0'
    'BmJzMKZOhqfxETalLGBp6kvsIzNz8WMz1rpPF5/9SbUauZPiNhRPBIFPK6i2p9jgIrAYzX5igZxhZWO/rzD8vy78D9QFfYGdsnks'
    '8ktsPDeI/MT9vVcNnnrp14xCarB5FZvPLzWegwppeW/7Gnpdas3xE9flPxTYW2jbXR7CW4m5lJYBWyZqXSQrusez4YBJumfTigny'
    'PAN4lniQw9pZ+l+YHa3fxLTzn0I8yeb0e8bgnY/5HyMtDD3Fl+itZsRAk/Oj2VJcnnCcTQ3asHHt07JuaezAlcPbcFepErhvMqO+'
    '80Z3SiibMsgSe8Cy+7LJ8eCeS5X50UH1usY235ulkuCv17l6aUIYq9UWK2PTqSC37PbRgH5d2si/WzQlOkbaJloNcq3s+spndC7o'
    'betQua1yzI9CnfFfr0fe8MP5+8uL0eXYux6Ox6ObSw8Hfhq34XGis+HNz+7nmuhG5Zp8/A087/YJlTylIOq5h5/iAV6jGWAGXuOi'
    'dTFVqUSNu0NpDhn1RUXUMXR7OFT2L8fw0oVfG9fnf5R7rWPY5RVXwfWaPXF84fZ3MmqC+tPo5vb8qhHgfMrA2gjmIZyVlySNUFd+'
    '9CnVxLGXj3pDVQ0Sf3F19vHDqFUXPdbBjmzPL66vbsbDy3HfBmPZWTgpQytPsZVy9Z15eO/HAXu2GSpONVbMvZmjVTd2O902Fxnk'
    'rk5Rt4jr7rIpLW2SdWLReQOnFf5mlOtRt8G4TUYdn1+cX75vsqmd2WHSQ3invbkJU5Na9wZU78jY2yHoXukdbcFMuy2i4uRxzO4q'
    'LAnrl80sCarCDK/2xuzd1c3FcNyEmZ3ZjVmtsd2YVCKBiM1UTT4NyqL6buaK0xK106dRe8LRHoenzBunrs5+U6EUdjqk8X6onV+e'
    'jW4eS9MbFDtRvGXURSoh9wHwCQQrfvfyaQRf/YsIOnUPKyBES+yLYRWg29H18GY4vrppPQX22XA8bIJYjzcAS+fifusJ8b98PB+N'
    'vb9dXY5a38UVwn43AbVu7I889/8TUEsDBBQAAAAIANqYS13jLsIzQUAAAPYBAQAKAAAAZW5jb2Rlci5wedV97VIbS7Lgf56iDo5Z'
    'uo+FLIlPa4wjMMbnMGPAY/DcmcswopFa0Ea0GLVkwznXEfsQG7EvsxH7Y99kX2BfYfOjvru6JfCZ+0HYIHVXZWVlZWVlZWZlPVt6'
    'JvbGdw+T7Op6KqJ+LDqt9qZYhT+ddbG6Kt4nk0L8nM7SCZTcHY0ElSzEJC3SyZd00Fx6Bi/eZ/00L9KueHPyVn2BF8vLy39b+tNH'
    'aGGQiiQfiMOsPxkL9STN+/Bn0lxaenu8fyKOjk/FZToa51diOhbT61TczS5HWV/sfjiAMsuy2jJBWnZAwbNJCjhdZcU0naQDMZ0k'
    'g/Q2mdwUYjwUb/ePTo7Fv+z+eV8cHO0df/xw/HH3dP9tExFcGk7Gt2J8l06S6Xgistu78WQqsml6e5VOAVhDXE0bYgT/78cTLjyc'
    '5f3peDwqVOm7ZDLNklEDMBjM+imXAhATp1RWQGfShuhfJ1neEHeTMRSeLsm3k1R9uk2m1+ozEqhfMMD+eDRK+9NsnGuQeXKbDqaz'
    'u5Fssyl0vbyYFhWI/JLd9ZDMaaFbLx6Kpd7h7l96H/aPdt+f/rV3AmTaFzv4onmb3BfZL+nSIB1RwaVeLxmNej14Ha3wIK40hPzU'
    'K9J/zOAjPXqbTJPjL+lkOBp/3Z9MxpOVeGlpqT9KikKU3kV/TkazlD7G3SUBP8Q/+OEgH2T9ZJoWIkG6XY7SW2CQZMpcMhl/yQYw'
    '6AOAKAZjKJWPp2KYAclz5iQCossp/oPGC6CmgGFHOFQ9K4D5xmKUTK5SqC6u0hw4YwT8hyBOr+F9et9P73AYsHCWX6cToPBAEK27'
    'dw9deN+9MH25IH6FouN89CAmSVakAwKWDU2zQawNxhFxe+xjLrF6kxRAnRFAx8qFKGbDYdbP0nyKEwno1r8GuoVQayoyw6gQ4B2L'
    'paKVPTmywJGT7F7TK8W6wKbFjSjSq1top6BxHaRDOacj4L8pPG9w2Z2jcQ6ML+vLb7dQTn0EUPyR8JE/BCrLr2ShtJ/tvEtGBZZH'
    'asjHl+NxMe1xM6eTWeqzzt4klYxjERFxlMQ7SVMiDU7q7gX0Jx8Dw9+kF2IInYSRSadJNkLuSov+JOOBH/PQwbwHasH0KiSwPej2'
    'JJk8IN0vLgjMBZSEMSGZgVUn6XQ2yREforQgUjPOFxcRU1qTStKPKdTQ1I4vLri9o/E05YlwcSGrQIPQXDL6mjzAnxyZKb1KJ9Du'
    'EGABOamiZLAvyAqF6g6SAUZFUYFlyAXLkgSabUIrhA+3cXGBIwCoMDMPoUuHbc2iX5NCTh6YHA0xhgYmX4H3JY+WEJQU7E6mD3ew'
    'kFiSTbEo/lUsCHw6ntwmIxBLPfkskn9jNblwOhGn0ATkTxnPMkScnip4MNO5u83Dg72Px70/7388OTg+OulqhqSJK8zciYYru956'
    'poBFy7/C2qHw6mFXNHLflmOxYnO5+7MCCOpZfzmbGhYTy9SDZewCTYMV3VHTSd2dim7iwyd19QCWnqtkVNHh2v5KPFlo2ONGT0bp'
    'l3QUSS5P+ihZezmgzXOZat5KwaQr4oMIfxkKYJHKsbWe/80hPZYikhQEs1fM7nA1TAcEXc/CuJY0h9g2U4CAUPcJu2/Lqu3kC8iQ'
    'BJYtpP5jqAZ9k4TbUaO2//Hj8cfe+/0/77/v/UxdiJgBoNQ8dq7ryQr9gXqTCWsZgsZGLP8c6AbKRocXCgvhfvZbonUKkml/78AZ'
    '4wUQUbISOOduksI0Snu40pqViYdYLTJc6QqkISzPPSNmhlmuv0YKphbLuCbBf7Ui0W9NB4v/kPdMHw10rz2eKCOo6yPyWlXyKVXW'
    'ooZEsXlK0WJMWC2o5M9w5cNkfDcuklFXgyxD9HoTf/O5W5LImbY/aI6XbNI7bJveK3ESmBTvGTbMaeKLHQ3xlWizQEHNxREo8CDi'
    'JVZVYwR5sRY9qdWUxl8v01yZWMFSSFylSGvGv4l2tICa5KtGoEA83F6OR73+eJZPqbyvLe3/5cP+x4PD/aPT3fddS3dSqKOqIPUn'
    '1H3FyXQCe5gZbrl27+5SXGeNatVl8nXFAaxfNFuhtqX1FKjR2NoX04k1L9a7iqaz/CMxAesebs96ajSi/vUsv2GSWZJE98nVAk+U'
    'XNBd+ppNrxEqbfqadn39GZpCQaLqRrHzppkMBgqbCJU+/cXCbMeVNzta8BhYktsQ5JLu7iDDedzDSdsjcEWEU7oh8tmt1VtsBTCE'
    '0tBONEpzKhVzMb+FM3x3lokfxY14DrIrj1CExd0og6/t2H6OD/DdOQ1KhmM+SWDrGCHcc4Mm7D/6vX9MiM8vs2kPMLiaXgMBkgmz'
    'GzF4j+r6sreGua0fmJkWb8O3IuEvFhXG0MZ1mgyAEutCPBO0Nme8eQT0sQtqmWjQfkzXfCaOZreXoGYBiwL+xNyIfNJH3Yt6YACV'
    '23uuJdHez7sfe3vHn45OewdHbw/2dk9JMB39dPrzGXb7/EzT4VzDAUHI3WNVlRQeDfHw+O1+781fT/fppSKaJR/f7r/b/fT+lMr0'
    '9o/2jt8eHP3UdehpI0qUwRW13B+/6LYqChv27CpHngax6aFdJG5bz6AFICFRmwfafKdd07jIpiQ1refjKWiXuR4CFlSFB3dbl4f1'
    'PJs+0OJWifwG8PG6fkuDuiNaNvIhQh99OgQJuOd2CRBD485tAiRLJ2ae2ey9FjtVqD3AAqoCHu0WTKRoHRu1wOyINiz3sIpvmbq0'
    '/IcQ233/4efdJ2PXqcWujdhtutgRYq0FEEO26wahGwSgke0AJJhkkQ3qj7tHfzhoONChz/96EC8Av73miznDDFTDCCvms9542JN8'
    '1rt80EqeXpxLe/Ca9eWj3NUjf5e42HC+Usq0/Sa02LDohGFEKS6xiW3lkaWHUWz4u7v/lWTqaWAVApr/1AjnuXI5JKRJEWIRbfZx'
    '+NNP7pI+zlzNQid/PXxz/L63t/thd+/g9K9nshfnZ0T1c0tAH+QZWlnR9DwbTY1OiyQCniUK6yEH6p/sMpORHWc00pLfIAN8s4Pq'
    'MJpdrpv9NBtFFs1eaGytNfqZOH5MExY4JZHgf4Qtr+JKC9Ou3XGeyA2UP/skSy+G7KNNJYGtctcWlJYG7c7E0HbNtnbpQeKtfdh+'
    'UDTFnJ0GbTNo6nQXMzaghLGV3fImrIz5h1GaFHqSijRDkxVojBXmYgbPqoHZz/iNOhYJ/NIWr3bcUvC9vTlvB2y3Jm5nxVRcploZ'
    'A6DNJgD5blOLvyF7xH5rnpVmkU2X1Od+y/079qJqbNweTicPvh5zypZctAEAHyigX6+z/jXupAvaOoxnUzErUCMrbYYccN9pW7BI'
    'Q+NBTojy9t/vwlu9/ddb/wTQnSVaWJGZEZS78SQlvuaRLjIQLNPRQ8OD5/dCktEpdQfaoi09/Do4FfxnMAkia4L5FgO/Wx+lOLQ2'
    'luiikht8f7tTsX/fcXfxO3UI1C+DtEXXNoAd3w6wY9sEzhU74vKuMGoiNxexeG0L2HnCtZ/kKFGugZ5AglsewCSnvSxNx+ghncZN'
    'cTKeTB6aK4411W34rHWOVIW9y9FP+2TLD0Ajz5I0kP6wxONA+2rkfSwlDQNiyA4T8hHdg4ix5eDSY1RvOdcR3enEVYXmiVpbd4Jl'
    'yy5ba81FWaualTDJI53m49nVNUoDkLu8Jx/wdPrVhv1N6XzKCpn0eKtCwkupYYUWFL2EBIUs5HYR9EilnwpvyQDStjcXWrxdIN+h'
    '+GqvigXwdWDhqjJIVtghywYkbUaUH5SxkI0fvLvxLSIadQu7uXzStY04aq0pW5eAh9mOA2LjJn3YAc6KbZq4utbjZXpZUQamyfIh'
    'Wi5lYEHUM2RiKh3A+wbvmneI1QnBGFXIKknFLLbjcqRj5tRyst7EViE9FdcsfaeADAOQNNmRf6Msjtki1WDGQF0ohdEnf6Mix7m0'
    'vz7VftvQzYZspfM8y0fHsC8WFfpw/zrt36gQgCy/mxFrfgHVaEDySxfkiBjbaWtHxdh7xxqLN3RDyX3JW75IvpyB0N8Rb+BPOpH2'
    'zS9kTLB9E4HNp+1tVRg4rg5bCXvEBhZAWiNRVkStlz3WbH2xZY222Y5KShjhwN+79j7z5PjFwf6eaG+3WuvdTqu9Ee3HGAu1HZBW'
    '0V0CPdl4aWSBtpNKUp9118498wUQuSkFPxom0Pq6bm3b/dcSUJPnbUNsx0tzMN1qrrPmp62FjGdHmoEQR0kewlRSyqD5FWNatBkb'
    'MdL0pFnjGAyAvFJEP2l3X9+P5ktxmk5us5wsuNyNNdkNxnKqX0tEFRoSU5SP+CJehGzNdku8gcUJlug0uaX4GWCPr+PJALukPfyM'
    'xrqNxl0yQErzkDEimiP//VDoqbIlHAxVHoPNJsa0sL6CbITyB5Y42D3cgn6MGGjctD+FMVvfiG3BQm4RqtmTNUvzlVCSGB1yxBG5'
    'ZqbZLTZ9l2A4Hu8eVPQhMvJtMhUvtMTDGEBAmImSDYzpiyNrerhLcAXNdUqxjztcXO5VqXWJNX+L6HVDFq+mHJJts7nWXBPv2I6q'
    '8GaytDe5KrqMhlSgJwsUOvjnkS1tit2RMs4rWKq1LdNaogp9V4NbzS3aNdKQ342SfqqEiCSaHH2rm4YjVXsOZy7AhNvNDoszMiJ4'
    'fdxoLQRhTexjtFOi4rcGCh7yFpsUNcQ1Y7JoGGYg1S7JSWcfPfQuU1h/pBEjQEbWKRZA7aV4x0yMMh4/mNm9sWExC71j5acuSmyB'
    'FkG+/FlHZJTa3DZtquU51KijOe6RrWex2DWpkz1x/bY9flZ4aH+CtrvCMmCU4lhgsb8bF0V2OVIKmjLaS0ufY6Gn2L9LigCuAsh2'
    'IODsGylurmHbC1uE9E5JyvqwzS7FduE2SAd36HFRMXdNr+S/0QaXVSLBATuMjKqAiDuBebKu5faWaz1QDWuwTx998BSW271QJZ3q'
    'MFojHIauFYoLBEXX4CBF1yCtzsX1eDYa4A4Z1yPYkTVLMNhf6EIJBxGgijorMMLcUXKVhVKGskWhqKgGaZyxNgRo3iOXW9fytADp'
    'cNd3FjJrNkLGzsPQ9iRQ7k/B2j+fL2RVZ7yad+O7KMa5/DPQIl+ZKvOLuHzwYp6c2g5kP4RmvVvC32/NZqs/uS1jUCK03eFgfuNw'
    'Q2FqXE3atmT8Ez1cyXvKO2NNdTOz6berRlvSAceaET2T+OLiec/mbPSjtLuelg1kWEgJZfjn4vWO3Y0ymdTGw6rklEGPTbnWJQim'
    'G1tUUnUpAx+rZYel378gFA7SoaqueEGouAtNYeSmKX3FYFurRE/OeFWfS6vtAaifoGtlZLN3qgFqXS1qkNrGUwIzVwqAhlg+bC/j'
    '7w79XoPfQMXlw/VlquLQy3UOGSB+s0yR7hzQleDcGWwCkxMjRCfpHaqYOem8iXSycOiT67hyZJNrWiXLKi+lZi+HG1dveyfXaxpF'
    'Eqg4Q2DVIWc8qNTF1JwXmBshUo5vVdg8Pm7E3oLaDQGOzn7VLoeuOUCyZ+JFemxzjHw8Yr2PZXmlHTJIDEnnYBMypCSeF8hBgQPu'
    'hCxml0WKqn6b/cl2XNBPbzpr7Y4s4lLR3orTa908+RkR+deBWEXaxzg8GB22xXWClhcV/iAxiOcS/fS4xzGz9O1w98MHGCsOKCIp'
    'ARJwTal+e7VxS0535KBYkSJLFYvbY+KazM6vmd7DjBvohrDV2JF+C+zeQRxXyDxUsgyAxwo+1VJXnEjvqnzwn0HOyWVIvOdVdWwd'
    'FrrUxgFX/lTv2WqtKPY4oSPoR4r807acVaFiRCQnnO5/PDw4sscfSHQeu8M6xxpSPaSyogzCs3otzSHaMHqbpnz+S1sgLoGBB8nk'
    '4bF8gBq4Ivdbqyl+Np/GtLFa3HIDIyLpLyGeNZtNZQrDI5Z6w0ynGrd1PKIaB+n7VVFFbI9hGhEfS1AmfBHqhgMv8MAOq3LKb9WQ'
    '2xrgynVhLU+6+aY44EExXKgilshBCHXpQFJmReigSg+PEoWYP2ANd9TJ6nMJvZo88Akl0YKtBcbXwM4CCoIWmgyhXxKcoQGiFGEU'
    'B2AGy082BLEHYwuPY2cCmfFhtgdkFaxxBUtZg2Tp194mxAj/Rmk9WLN82OUZF20DB8lgLPE7WBnL02lBy169sAQ4Fnuhozd0BBEo'
    'TVRQIoBpx54EYpOnzDC9xz2t2xl7lYyIxlocJeqhpUJjoizvj5qlzXpcNdO/U7A+0V7bUYs09kfZUK2pxHwOGOXI7MwjGC8/NsNC'
    'qCoiSGguKaj3xd04pzklefrPVvQFb/H2jEXjPW5nGiJR0x04L8vJwy1OKcBiu4E7PzlLEdwH4KQ9zUntdrsF/1oEvdVqtfG/hJWM'
    '0FwHm/0RTKN3/nmdWlnkijdffGgZRS76JpHURovMB0JGBs6Xkiou+THiUsslCU1vHFBGFUiJVtMY6JX2z8Na8t8/XpAQVCVCSit2'
    'rJRUe2PqSBI8wR1BG/yvZX1ogX4etfijfsaf44Cvix14GoMXL8S2RoO+eRE8jLiDy1kGgq9zjnLvWcl2jnN7hmdOCgwFIyUmmaBs'
    'FmkCK06RDdIf4qXeO1BN9z/2PuyegpJyRL1r3SPaC/0KB/koCO35vxaBUNn84yD4Lf/XhPBddPiusViIH9QavLizxlt5dweDQkkf'
    'i5+jIpauLTK0SI4ulKRm0HKNVSY+cUXq7iT1gYGYdI2BsMX8korPGCOKxmIuzRkQuIaEXLmmLeC+qq27Lk70LDV+KHsd5h7yoq56'
    'a73m9AMZWsEyjN+yfHdQB1/igsfuPZTH0oUnF0EboBUbUfxjhur0jnIL7shq7LkeT3IQwywxjPRD4zGDQw1/G5+ubuNrMpR+gp00'
    'GkqHgOeMPk/Y83M5nk7Ht/RmyTonwwggwozCK9Fp28FuPgrSV8+Mp0ImWNJuGz9+1hCf+WQt1bcOQw2HytqBCGCPWzKu3Ip8utPF'
    'WljsM9qHZLG2I+dpG2Ej40p0JtMZHhibnJ997n6GD9vnANYTymeyPSqmm+8aRLCaNe/Y+6vmnZ52+pxm1YyLrseT7Bc8GjBSx0qn'
    'mCUjZn9yZhzKfrKNC27jYpFpsiFOXe90Pb9LtzYG4Q4GbL1wq2NQW9BpwnE1rt8kUJ9zVjjywIy19s7QHsqdIJ8boIGO75D7XL6P'
    'JfdyaBHxRbRZnhlyFo3IaU6c8Jl3S6jb7qBQXgooDNvcqqUcKDYCFkLmucym1gQZwXPvIYL/O8M3PLOwq7uKeZIBik/Xo+4KZ1Jk'
    'tV4IM5nTfGBmCw7eHK+O7xbhoAW895X1d/M8vRf74oPSXEECJlXQttfCPLnrhlHjFi6ZTJKH4j9YJJuYSg69wNjGrRiVyXXLRFyY'
    'c+d4tua5gEIIiKu8COIhvr4Yw8SaqGWxJJ6N+6xjm6ML+wXsl9ExRmttmebeuR179aUpVqG3+BpLWFeqL9desNwC8PxfzI5qn1SY'
    'MK/d9wc/HeGp8d6H45MzbegCdZ5Nzno+uquYDG8ACdYDoBjvqkDDlkaGYNyXXq22z+2F0UYniiSshgKKS7Z5xtDoGX805cyCClLi'
    'AUWUTNAV6QbwkOVdmkx3OrFzOirCGrG1POoa7hKJUcpZPkutWENUgO6J5x5UMh69hWQbDO4lJ4p/S4xm0EAtYAdgAdERf/hTXr29'
    'cZi/gG+cUxAyNXU2gRm20aXf9MoSuOUQH/3Ez6JSFrZmN0pn1vmUs2/FKa3SjpJcY57ZAlVWmffNVl8HLplwpXr91F6zLQOav1zr'
    'V13QgU3KBG1IfaQ9zIsD0Y5GI3zlMVG5FM+LA34mjtI+Gp0mD5w5RdkzGItkdAVK0/T6VnwlVQGankyFTLNmabjaEIMaJydxeHU9'
    'nd4V3RcvrqD+7LLZH9++uMa0gS8omdSLrCiAuV+sbb5mHPO+0jifZEtlRYRZPBvcEyzA6MM4o+mizLgz4J98qkdljgWfWWHbtsrj'
    '6qjsV9kXtNhNr8cDPoJuB79ZxjeuR3nkMBox0c1ypDfAGqUJxi6WIycT8uKDPjeybYKWSZ7aVPAiGh7U/vRe8nYcMn1L/KZfx6u3'
    'INJGmPJigGw8mt3mRdlKB0P9NSH3AwWif835GyW4Q0CcLBK6hxsc1/TYLLk0VC973rFmOU9kGBmKox4gqJcGK1CZm9M6o838q9Iy'
    'tepJZDsYnQNGCcarHbHpnV+l56s73l5HbRaCrXqmLCz/iy6InShHgaBolk2JX0pvFblx/eJSz3GCxOK/iQ6FLLVKVSoD7kNwQT/+'
    'DCJgswwFm/ToCf/NVgmaUUBowqk3JUiT8Vej+WfnIXyhCOn0qKxzABFO3Fc+g4S7oioLy1w4uD8PlkWwz9WIom4H33/w2Y70urtJ'
    'cnWbdNEf38fYpJqTdwc5TY+Rir3bZUu4WQpgOsiVgo+/1Z5pHq7skhvrV8DtG86gX13svhnAOrPiohHU/ikVFb5dBIK3I3spC3pP'
    '5i+w3xUhXrkoLrYgWjVrYiKbZWfVm5KjSuUqst64YUCljpVTE03HPXZbRl8wGywz9I5t+5ZBYBEWEK9fiwwnedvaFqfY0XQQsdRR'
    'dnxJqLRPobiW4r2/txc8U0GRbJejcf9GHXaS31RQO3+LFEQ7+r7/tTcczybe4env8FJUerXRpQR0S2aYXrfsW5nBHLSc0NpD62rI'
    'I3T3KuBNqyTSgLuJDhJ0TuNeDZZX4EDPYootaYOprof4WPB05K2gt8Yuoellxt+iPzROsZWr7RhHfF0HD0Ef/BNXKgxM00oVVN5i'
    'yh0c/Xib3EW6MdjN3PPGRSYtyvImrtU9ta2PrIS/0Y8WamzcubcPg8VxrKOyVMeCZyZtpLic2wUlSf55HbHZuq4nv/H5Fkc9PAA8'
    'YU3E9CO+s7AhrsdfU4ph+nqdysP1JjcMa2Ja+3ISGlZug+yth8yrkYv0HjY14hYmUabSpZJDeJv8pxPcwTyQ1U/kKR+ZEWuYewn+'
    'bomPOt/PG3Sk8vlmDhEjt3MpxiLgs87wxPyA1W7yUhNGoEc6PZaQZL+VUqrDEvngjmQTk8qoFZI/sMPFHjTERkNsOtLVVNxyAvR0'
    '1TbUakO19ib834L/QKX2y4bogBbZgc8d+LwGn9dApq1hO9DQ2npFG2vhNjpQtwN1O1C3A+11oL0OtNfZqoCz7s+Oy5W/tVZgo60L'
    'OactoKCtE4RFuacG2AmKPPbi+m5IhwLm5u6D1cY+MbLAsqpWR9vjTC7wKe7UVCK9utXq7LwB/+3IRVNa7NhVZVCtXdSCpSO3y4Wv'
    '0hykypVZVX/afX9wfNJ7f/yTfp/e35Xe7//lg96kSILRMWRFO+cQPjeuaCDLNPENR7WsOs+cxGbQvtX2/lHvw/H7v555QM8t5RX3'
    'IW57Omef/bzSj29jIuWrd4JVUlQbiyNObh9ZZh+/O3Eciqo14xfR79g7CJGrxAl0aLFcwh1hg099UTf4qpIsLLH2VRBO8ZDD9IEN'
    'EKUgYM0bbR9o+ui+eIE6STLpXzeLr1P4jRaQYZaOBqXd4o2htOpg3A3E3aZDl2nPboIbKyqIXjva0wAjR62YDs/kMoonuA8ZSfiS'
    '+c/wa3g/hSjnZoNrUapbucNxsIbtbI4nNM5xJyon0xm3/xy/n+Xn5yHesIBENkBFtO65IxYrpYgUlo89v3dHmW3TQU8nYC2ZMAFQ'
    'hkcvYM1zjyYmVyC3C+9+AqUhyH0iH2QlsczH+zGADpCy39P3Bd32C56T/K1PSdbDa7Y9iIoISslXwF5srC8Er+PBcyO1PKjrLzY2'
    'Krxe/9y4AwnQYaGuOKbbA8isRPYzGZifSjahDP1k2i5umk42fJMIX+9Td/mhajzIOAOfFwQdmlo0avxJw8c+jXLLbMNULCS1vxFo'
    'yMjgKRBl+iCKPmYdopA6CesS42Pw1hOpuPqWxqzoyUOasEKwXZrmNUPaEeU7TVhl+4JWFM5IlnL/OCGZb0D3HJNe8IblPfTMcHVh'
    '4k/kYtdptCCBrwFrpLBFWRWsyLBqqetT+Mryu9tUXjXW0zBlsXeGvs+sOAidByWROwOZ8ET720MbhGeUg4/f69QqjutVPe0tepQ/'
    'FOLlAQmek68IN1ikaqUN16t8trp9fkahNBTloIxNmGpT0qbHtME8Ip/LxiYfHMdWvDbQcGA06qQSTFkvoxeqehG5udGfqYMAswKY'
    'Aw+IwlqIefJsruQQ3tTwejFN78gWc5PBIq9jYB1BGTY48KrtLNgO4mcOjHN/OV+qyFbqkrCUcNMBqpIBLBlBo/lL28qG8m4cefDN'
    'xdJNU+TgbwfB4L7nMjnrctbty8TkVzgP0sNtpKTJ1PXzmcxT9PaYLuBCH2cpqYba2SSDL+rAuBlSCxLepVO7fBvtxOSk2bCynCqB'
    'oqUIdi0wdYzcZdkUUcWGJZX8DYstruhv+bWJz7CGr1xMjzhrC7eODmoDatjllbO8nokXGbkKHdRzjlsLw5iXgkXD2hZQI0s6k6VW'
    'aa3EBBK5+pfpLWthFqZRooVV6diGo4vxEgxTI6SBOTVL9MNG9Zqh1ky2jVxcYA42OuRnDrzYHi7SnjDVLsbk0WdvsaJVmdtxlSxC'
    '2It+oWdxKCzOiU6rc69hPQr+tOCXTsHPXyg8L9vfd5xh4tLqKgtbW1osqk5qOj6PKn6koDUvddpvuUeZH9eh+lQuqVT/61SyXKR5'
    'Lg6q/SZNM9dyNduaaDh198PsllcFqlAVtmhcgvNK1lgBXdSGaYIZOAofR3ntXSoRxNzldCIPAx3NXEe10oEHA3DUboijDvxfg//r'
    'MXf3U+Hc92Ezk7pwTcY/cDMREEQ1wIDRI/kb8ciqPNvUbmtNW7LLziN+FixeLkYtvWO6L5pf3epVH4930afyD8XBFP/OXdkdfE4w'
    'XM028YNEecFxJpwR75bCTmCc8e66puUHwUgEDCvLYq8rR3g3Qcb3HJKVz6rjg3R/uLgMkroV/+d/ijxI06MOvItuV9sx/MlXZZRj'
    'W3Tp/5r82wbZDNSuHJh7vHpUKkd80pLXNK8tdhlEg2Ry0x3hFO16H2Nrr74khbIkIZqk0n4q0xMNxyPcPlNGlpGOykomaSLWNYUw'
    '0Iee0zVNEzMdJjc2FdHFPdERTPCz0UJ6wYjA75v4dygl7UfRDV0UAy+gS+tU6N+R2ZYkXygHDAyg/riG7hR2GgFiO6Ld+g9ZAPhW'
    'R1sd8sUjTtAYEwtEOQjKHARlDoIyX48vzK2cqFPn438kXfHx07tWi8Pd8jVLUzUG72juySwVRUA3YGggvXGfw+T6KeaD+Edsn0iZ'
    'UfJl684UCrWDUk3cK0cGilHLOQuWjLlZ9RIb6bMmFKMjfXS2qjIg1y8eQfjHRIUkbcVeWhMNbSJdoA+I+Bkm6kUAq+gZbMVdur9o'
    'cK9BxeePAMSYajj6bMq6DS5ktEeS4SU7FI9os2N9nqBn4h0dZ8zHoF/ymXlKOE0zW03VhonIzNP7qc5nFoB2i7e+hpop/3wJlCIB'
    'wW3TR/PLPFwI+N9LpTweWF/yY7eCDNaQ9UobdKI4MzZNrV7e1iwrH3T8B2v6QVIUKRA0dP5AMaCdGBKe8VB4qrxiCenNnNyoYoSd'
    '5cjGYJUea/PaYIA3cNPNzqyX4ZQuZHDmKiUmijAPUDbhY+CYzHI2QqMxK25H0gwPpJILrS0VHMT0LsPrxvx9BjzvwdrzpceneSx7'
    'H7RZ8Qa433zJ29jrEjnkq75Kz+290tubSoQVcjLSV2LB+xgv9n7kFdLHlPx4RU1JFXHo1HSKhob6+Y6PkedPhJULtFQoQ6O7VA6T'
    'dBHdcahfntIeaZ/veJcghOUNGh/diq93xEbYoafnFV4Y5VayjxlUjnU7SACga5AApZHacZgsSACbgR5FALviwgSwK1UQwOXoEgE6'
    'fqe1XEAHw2d2DdYzAn5XtWRcrfmKgbzn5b5oefhc6UsVE7yOgb0ZXzU9LEkHv22psLbk4bNGdA1rJFA3fkx5PXnjsCBahO8X5PdF'
    'OGgBzgH0eA28Syd9vu1iOBon0yggXGJQDpRMFz/+qG51k62wvit+pFuikssiUhDx/rkWNLjRQgAbMTfK2rFtfJDINjSj6E9r+tN6'
    'yRCknTu/oTlI+8MWNgo90qX2X8UuFFQ32pLEsa9TKIeRPCFXzG5RGWKjkvL9wEujCdjgY1WnI+toeZLV1jCmqzZy2iYodQQEs+vj'
    's1c7/J1OENAnU0qd2qUU3XaK41ASYb3ZqLFqDcu5lEu376VWjDhlU1Q26MWiLBZI2FxZmw1Oe822+L///X/gAYNsEEKZgitlvKk+'
    'v9uKF88b/NToeLa02yb6Q9tAzz4Rl0OHt1PhGoz9kM3XouWczqm70fy9d7jmlnZTsIX1ro+svRW9Aka7tTiMP1XB2La1U8WuJjzv'
    '3fHHw11Mkfju+AwqnQcy8EhYgUZNkkeZ39EL7RevXrnHOmvbZ1gGC+UONtXs9CYLphevmoMm00mZm+minycd3vyeqQa1YZp58n9+'
    'lU544XhM+pL/LDPzmWivd4NnAuVrDBkMpsvj97KUooQ1st3FbwTV1LSq6/OjIzy26VtQRmKr/MisbOaZOtNa8dOqeP5vc76LM3Fe'
    'D7ktnvrTqgfceTLgObRYezLgTj3g9ScDXqsHvPFkwOu1gGFwnwp4ox7jzSdjvKmnq2iviXYHPVKgyL8kZLd5OjSbTQGfNoEw6zCc'
    'UMZn8FLtbWlgVRMZQMwlTWS5BuL6/m7Xv35Z+7pdPxPa9fzcrufKdj1vtdfnnZP3ltZHKaecvMRYOWEv5gZOXet3spRy8/TUTTRS'
    '2G2fB3PmWGbnL7wHj2x81alC0JnMtvc6XDACnlkVeJeaV14ljNrU99aaHEQYgehkHXI0JdXzkhnGdNu2EeqT1tB/lUWLjpVzcoGl'
    'QHYK2YKMiftiGx2eCSvr0xyImuAEVGKHEK9tiLUHraua40PcXntum6t40DordSBEFCubWAimXhkJIBNFd6ESfbwZVk90n8puwKHW'
    'EWuvg6nSB78EbppxUik11Il7lUppy6RSWiyN0oI32mi1yDmJhnrCTp0WpMphXqEaZUoWfpddoTu/s8UbvABSKjmMFQGnLnSTMN6P'
    'vyqeDfx8KuXhWNU/ofLm7apW+0ghgPXqJS0XG2XFqW0t/G1a5bdwTcH1ZbOsWqxba2OHlu5tWoTWkWilRXJr7tJh1hBqtL1YaezK'
    'mhLu80tvYFfa9grpXJyy1Q3lcLKngNl0qVPPtOsz2Y+2gvLbPrAI3IMGmsgBi3I5Ez+KtbJYhvKdYHlZgb3ygVprc2p1yrVsPiwJ'
    'iHb7XOdia5fftszbTuntS/NyzWrN5+s5/ijCwUeAn7dKTdPzl7pRFmkLXSteYWpK3KRp6tKkC5HJS5XUecoDeClhX7BIK6Az+VWD'
    'QMDzKwwRxiBfdPtxuLQOteLgga+ZPA7BucZUgBRe0NoMwB9lxZSvr6LqDStOi6AEcNU5XDCYxiRzV3i4R0Nla7Bl5WuzTI9kF0zH'
    'CA1DKbmfxSMtBgpU1jXp5I3EWncjf9AAnD043tpJO/Cr0fgSDyajpbhEDwTzQoKkKFjVe9cDoymBZ6UlnQcZnmOVAU3u3TeKPRwE'
    '1MNFBsVp3cFrHi66FeeAkLq0y1norGuN1fvInFpQF/xY9zVZj83RFoWPmSKRN2axJdEsEBEduVBfqiZYyaFf2F0h2QmMzglOmWXs'
    'a5t7Gix+YdD4SZ8a2aHqfqtuELnuIRelEfJiO6ymJEiVoc524qU5gfCucbdhyCuCCACILzwqgE/wggX5qK+SdDqX5gZa6IRb8Hp+'
    '1qFW9FPVEjyWaQGcdiqHbwFax647QA0jC1s6T4KZHpBrKD1GtZDdo6z5U89BRCGcZEokGPoeCn6OhzAnaTJ4wGv7HqTPRpnQG3gb'
    'BYpR7C/pVbO8f42r8UBHuNq3NIM8SymmG/OCuF4qhfMFrNGsW6urYbj30tcgs5pY9+8q7XV7e+PlajsG9KcIvhCfTt+tbmPqr2Ey'
    'Gl0m/RvvdkJKZotdigWTjQ7OlS8vwI2ac2DKeulKcDo7a06RoaeL7se2xDMXgXmul6aw+JMl3BsH7UOLXYk0taQvMLGnoXWznzUV'
    'uRa1XD7RxC9xMtDZ6YbV50nt5VY62wBKvekkMlegoztAAQkeP3pGscuuH0lW+L2ctJw1ijJy4AUt5Mh5oLUwdw7KSARoYOTN5Hoq'
    'BPwF08mDv+08nTzY7Km4ja7fKMk4gmikwlz6LIwmAea7aD7lGRbYd+/qDmJvevDHJP+ciRfi5DobTnt/ODgp37lXQvuPu0d/OAjj'
    'uzDOC+FtxpwmaB1qK7PpcHV75fHIzGNnO8uHEsRc2F3O5lxPX77c86JKICilQOefKGlbc3ShsHqirhj0J/wC97aVWYAKuCwg0e4x'
    'cdQ3JW7UdwtU7XLkgJQrtr7Mzz32yIe2C4GzqEHzka7h48SJJEWmPFUxnNHcKGtBMwk5OTMV1X8liM8JDqUtuOW8AQ+KZeTrQkS3'
    'eNhNZRG6w+OKkwyjA6mGsybQFbewEyocEaXudxqKZdkj5aODGsuAyfKQAlPpK6dDmQHC6UBRRuMX2aNA+ZgcGv4QuK6QQgL8p4o5'
    'nNoVMnlPHR8u4046AR6O6+u8SkiKq+xLmjsMYyuDTpuvnK56QYd+hsDhyqnj4UQAy7/iUVr82MthaxXZ0ONvy3UZAjlLoEry5Hbj'
    'Vxv7HybfmvMBUfh/kYy6wkPJ7mH8bSW0/ngzwa4RHKrAQJeBWXNRK6DmFkKzKVFpQ/1GvGyx1BJNikZZmMhssR7EFy+kiUveUO8k'
    'Ylvgyk4fI0+MHX063P94sLdASgC+RGpNHOGx4KzPrMOWwU7p3H+W382m+hYzqa1gOpoBXXUEkuZqMp7dyS093hYyyK6yKW3L7WR2'
    'dG0OFUUAfE/VlCOMsc/t1irl5+NL2DD8+EsywgsclfTzTsdSwjGJG7VXmZ9MI2bf7oSp9cY2NEwFKwFhtkAHP5m5jMYGr7nC1Ghf'
    '8HKpqnRGrfKSsObt7/rXs/zG4jok8FnWRc/A2nnlbaDo26GaMS/f/BltamSIM9nB6hhl9/0H4NJHcsu62B3dwQ4mwDKbhmXkAmfn'
    'aTdt9fBGzxOKs38E4TqLE65z7mmtB4Z3dSpuHt8qBv46tkp60PjsLtbm1Y0u3Gq3bb7FxwXfC2Zyf/PBQmkMsziOmHGCuSTNvYmF'
    'YtuMz1mtb+gl1QPoQVMGtRRP6TEn03o0kJe5yX0E5pdn/PCcY0abvdwD5fA+TCe3i3bch2cokNwYtEXYXCy5hMuftc6RgdfxLJ77'
    'on0OXN5uxwsdZnGkhCUbvLFXQsKWDgFowAeNENEVmVmIOOMmeSIAjJJsb86jYS2RYkw7uNjsdle/ObN6gxPo2bN5y03SdklnHq25'
    '1q0UTpf6guW5SHoq9zPx05tTwLCzvb7aaWHkMF5Vguj9nOS/ZDZ+7W0nzno8TbvEe+q+X1IFfxD2VzcRuFMQ9oKdH374HmnEKkrk'
    'SiOKm9uOxb95Uopykvkzp3WftBMKWiVgr9AJmiTDiiNbE5ubKQ27vEdaXuZAOdN327vtn/f/gvN3d/fdPnwMAYPun8wupwhM16Dq'
    'NsTflzeZGWkvhOyqxN6botSry5bfq+H39epNS/fq3YK92nx6rzaTwKGO2hzeNZr6Qf6FIm+ZnWkPCIoxNqY0YNOBy1gcsnB6CHh/'
    'cbqOh/JEOa4Qmy3o4e99ER6jPzzkZMb6QEC5FDBlLmO//iBWNlHVEi4For1mSzFWB5uV8iCKiKivX+NU+BFoutlCzx8/Rd/fcIgC'
    'fi20BZgjtzalKccWXC/j/+h5vN1eb7kc/3I47IeYtN1EPg3xPZmmxB8OThzWR8iS9V++e7dXwfqa71VxqutBnM/6WDs0odOW3730'
    '8nIYQqTzyO7tt3T39t+8eTeve3vf1b1+O3Q+9ntnNvPjbzqz9/7rzOx+3cyWFiRlkqPLpJtX6ZRAQTmzC284SkPZjubcTBBKrYYX'
    'JhXp5Esq884UO5hgp2Hd60cPqi2X8iyOSqmgvTB4/OZCRF/FvbjG+02yaQbD/ks60FehcJqFbDRKr/AiC3mN+H3Hymiy7N6dt+w4'
    'kWxF3UqraEU0sZ0g1+c3MPMC72ZK+LTuW83S2Q2ilL4S0JwxtoowFXUZ/hrIDBlIt7ToLWtWEGTVFZVLJhLjDCiIGXMNtl42LHPy'
    'GA/uVeQ10h4Xjzu6Xm6vEjavxXrbvZDtlY7Y2XIuZNOPQyGKz8RHbtgvxWNYytdbEbwzL0ilPrQlEMoCbFLxulX7+mXV22AIT2Uo'
    'TwhCKaKnrtDLQBlDazlNwqSujn4NDMLLOHxzmQ5abLm3s1aEYGalwhxp6WsS9RftqM57rb/xroCtiAIt42C4JLMvQK3XxRa4jtT2'
    '8M+7U9VeJ5z0dTmOIQo2FQsaVYR/7iX5OMcQ1uwXfSDTFeGy4oWJk6IwGPUYhbHyKjc4IFS7502+Nn7fFMcYiaQPk7ulKcMo3Zfq'
    'APeilMI3vrOsxUseEulqlUZXfQVJUVWV4qAoHBjrsiFCWWwH6BAeZmyp8KKsSoQYjFO2kphrTxLBWo6OrTUAowTvQtexXio2QXoB'
    '0/t+98IoTEQI0qK8GC99emnXClLTFmfL4a8WI4QBmlaoja5DP41y4QRPSI8Z97Q8YUo9r7geyF0bKZwsFKFgeSAtfPz7TYj9tXNC'
    'HhYU75KRYjPbs21uK0WjsJoVdrg1rU5fUTd0+UWd9irQMkVmsiUni3rgeIJ0XkeGyg1xCl2mj3FN5IDBUpl/6LihvrXHPXbYJPaN'
    '4nPf2x/9MX2Qze5OgScuZ9NS2zb+qOQtOYc/8WZwHP+WtYK/gtXduX5V+nhCqJ7YQSHlbcCnHPPRjslqqqAt/yo/fVueczfXiaoL'
    'W4flhlhufh5neVTQo6iOcM2b9AF06Dj+Rv1oi2ZTrLdWHHmqtEdfoJIHlbxwVSGnJaa/tdnHXBJovDVSgeXsAuagPVTTYteaml6J'
    'R0lgAqalMCdztnCzxJyY5aO08GK7SOqkaLqFzZOSAJeoeWOSYN4T8cSXUZ4yfTgtYNSDxiMlHAc07DqLwJPEWy0Jq2W3y3/2iJZk'
    'GCKkxZAfPCHllo4ktOYLWnYVY/L2PiqHUmkvriMrdG6lEqQzQhETz2nB8AihENqx8xZNOczxz+ITVJot6uapTQU9PfWletb84wQW'
    'mOS56m75I1VYBuVx4uu7tI9L7yCWefv9bLc6y617ApjC7Pi9P8YLXv2uUmXfpglP9UsKSuFU7slS8BDunsVgdUydSabGZBw4R+Tk'
    'K11MkAVieiRa9cupw24yX3xGQaeFvLZFspXBqp6NJIomLz7wEvyZw0srh3jr22VaUgelLFAJgo22Z8oR7zVX4upbAOTmgcx0hBMs'
    'cXPDSKp7wlf2OkMpFP5qcwSNwaKzFgzkCKCz/R3oVDW+teJtIIqb0mwjLYBOu0fyDGXSx+HuwbYh3SEdq3od1MtKXWaPYGCvv26p'
    'qRRYiKzVT4dOXFhI0sqC5xlh4unE0ZGMxMS8jtQJUL35OECqVyNHE0U1oQRV10VWrMaQl0p1nUN5qVSLikWUx66SMjnBSdXCaAkq'
    'qxOerDLELmQp9tU7g/VkkRRaMX2RxC2VZJKcDzbm9bOBQrzs7DG3cgKo0VkpnWag0vMWWM4BolZYquLq3o9YYk13w+ADqkAQ3TnL'
    'delmQiJIF4QDvUHpYFZpegfj+r4hDhviTw3xs16A3Wg0+kRY1+X44QAwPKtUEgCO2lm2uRr4JpjViJMIL/NC3uMTn90Lurq8yVSU'
    '8f2P4dFZfpOPv+Y+UjazwjLjJtPBVKTQswbO4SplDg9wOAOI+1govrNjdzA0vAh6qXLPZGHLihhD+rbsjBbfrEXDxR/njhfzSnjA'
    'FB9VjZjVhAwwdir808YszN9PGzx3/tWMnt3Zpw6fLZ7kZAwOozoMSgOpvswdSr01h1pysN6Z09tqx4vHbSaBWmTgkNakki4joypN'
    'Ta2EjbKbFFaRwzasIem0r5ikPKrcTMjsdOH0MJHn8uRgl0aV1t3yMmIZKxgOmSxKQt0p4jNGlUGjnj2QORywT2YP/x5tYxZxuMSJ'
    'Sux92D093f94hPnnUrzX8C5DV89k5e9nK+I5PkuLfnKXRpVRhuiOhPLnz//2r5oJQV1OrBjGyLoGscR6vhJ0gYUvUAPC1VfF/wFp'
    'l22Qy1I7cHQVyq5bPgFFVmKXEVCtCd3REKRNkxIuywNFuoM36IZepGfVHSIQv3VPVByWDMJyjkGhSqTfy8uI6fPv7COHkhbGGkrF'
    'Ms53in8soOX4DwXTjfxQUR+Y2zrS8GId9eE99/W4qCrkA3tRFS8RVoNMt+QDsmBa10iSta5uXHFQ7eMYjs0usnaRaiLGam30rHXE'
    'GNUj/7Z61AMSjI4iZQXFowaMQYH4dWtzWzVbKwDYs8SCUpoSFdUpmH+p4iUdE7GGQ3mj1KFTnZkn7WcNQbtyMusUSf3ekrTLLM9g'
    'l1rlYqjZfZLx3h0qhZB7j7IMvbCTBZQ3Xbay42ohvi5JpiRZq86WBMQImJH29w6YK4trdfR4RhtB247FJqg3ACUF3pVXwAxLvi8D'
    'ok8xHIPy4VC2ezE8wqrG8lUkGl/eCZ/QRe0zTIW+SwEwtIobbOsVPe6vOsatbbNDjM3OaePsWcjC80jmjCeRAyTlFKLGb8r5cBN5'
    'OccOfyf7LH2Qu1BZNO+VXDJaIWiTNc2BRudY2nK/f19Td13X5Trr+h51u81Xdmi4iwzegXDGog7nw+xWK4zA9pazgq+7k5ZnnUgA'
    'HxTncWn/rY5wGZqprlXh4Xeso1cU68Z1Xlesig2HPHgWI7RBLgwuqugPgWEI+7RCuUurHW+U15wqnPz18M3x+97e7ofdvYPTv5ZS'
    'fL628jFcZipEsodxRD2MgrtOk4GVgAzlG82UUGCK63HynHjKluDWuwPu5mQj6eiuN73HgIyVFcM8FgubinZZJTZXTOi5ZxW1S7P4'
    'WLG0VlzQjgHlIbCFUl7lIjcWo2RylTahdfGrgvJN+1FBMMH6NBil5bwBWumkVG5WDmekZO1iwOFNlG876YMgpjNrfjpTP5iB4+Bd'
    '06MWN/rGUzccAcQaTIUHxz9U5eUWyiirs2bJLdI6bpGsY6LsBWDsC/E1HY2aoRzC3bmLXb1ENIyGR0dwvm1J3zrm/mUJhJTG6z4w'
    'QrEDH17aI1Joud6TgY2AXzZ9UFlDyuEl8hIM6UekwqwBq1W5vFSUVWjc6ulENKdmbZirR3FIUDkzCgB09FmVMARzDaiulI2B8py4'
    'alweFV/JivEqZ4tYcTwi4TPrJZFTAbXAAN3Vz1mxUjrEH70fj29md9LCaDcTLwSaj8E7xn8g/wwIdI8Avb0RGZi0mz7iENOa6Ygz'
    'RjumjXv/8uE/8fSD1YntpZw8jBxGQaNk146YSgflU/aWXveUGVvaAX6hjRqB82eqCrUOGayxoLFgnHz68OH44+n+2x5q5SfkG3YM'
    '1uU1ZjHDo2WrWkAHmafMz27DIVrSuyd5qShbkh89VhUSg9SVylAWP+w1PDHCG9Uv9mRTuRoVlVgtqojQC1n12IlX2tdovqcplagL'
    'ZzU97cx4sPUa53gWtzIhNspZfyAiaTiMa8lYcQpFXTtPu6s1yrt4pM8d0ilhpLw+HMgHzDO9rcDuKnzk2ZW1OGDyQ225VbVlVdri'
    'x92jn/Z7rXav9dLoPy8dIJ2txYC0W73OpgHS2fRCpRaD0tnqSd1/AaOgFSLlmvz7WQ/0QnXLOZ+XjOblyFObS3kItGz616lC/DXZ'
    'pBTZNfk/tHVTXaYBJZmbTCNu/vM6j9veQW/35OTgp6PD/aNTNHac4RrWL5ojWgNN55rY7tOFGuJmSGfTQnds+Vf18dty06F77SXs'
    'XaevNtGNq15X+w0ufSZvOt+X2qJJVioNOOfpxLudtHRvdPl+x4qLIMWC90ku2RFUH6xrN12hL9/8v//9vyjDGGP3T8QID84u+hPh'
    'GbbPMS4lwtxW12qVE81XAc38uu3FW/9Mddesuu0nYW4gtANotiqAYhbSQfZFdOjM0mf6jKlP3f60W4/CSdPyufXNwi9AnSqCRZXg'
    'SjgG6Nau7vXzxaD+9tzpXZAeii8LiBB5PbMzqdwcidr4p2I9bXHtXIaqgXrre8a3hekcyQ3gTbpiTD/5veDryNFPgNea4odwjm9S'
    'HvOWf9e5XAcU3+LxuDa611pLVq12Ra2sonynovxn8TvkOq/02hycQnXWq+tgIhusiB/Wqnq04def3t6hpwZ2459LMPEdgaEpid9+'
    'h5B9mJuPgVkBtArfrar+Rs7IxTx3fpRkK0MLxuWpm3DwqjMgLf7axF9bzj05eauhinTw15ouvGHVWFqi1Go6w2pJGbIOiqh8lPUp'
    'g0tZFIrY8aabpBqqTZ2kX6/+bDXk06Yzk/uosDMwOHOv1ytG42nR6+HEWjGGx5WGWCFrLn5QUFasm4R7PTzu2OsBsiPbm4Zfm1YG'
    '2rNz95Vpwrnyk95Rg1xHt2NnJsVC+jiq1SZRXX+TEk4ddFXldbJcipUbDJp2dTcXmNUDz0qK9x/CK0p8Y5XSN69ZYFTZpsq8oVJe'
    '6AxtuoRJimVKaV04cLrvMJ1cmZx9dNQUYWXjWSHsPL5ejliZ9lefANbt02bpuW4avzaWFlhwNQArg5cBYx0oXgSYTZ5GiQxxoEMu'
    'N62yT9vpVLnWIB3NGTqnFHGkU8SpLJODqQkbV7L6czfriYubacmDRw+dOQdAylNOCi5uwMLOqQn7CgwxkbUblA24DMMlDZY5d6Y8'
    'aNKV7ZP3vwqBSpcGYxNwbDgeW0qxK6s4cuMZ7bTUK8fZ08/cuZOPaUOrLQCFvO6wTRpOoX2zLhEWYV0rJ1yzKhnQQnBQKvicb/mm'
    'grlbXR7XRMKLR0sdRiu9JJl++qjq26q6vbcd++e3Ez9v7TrdbKhchg3rO1kGtNZnPR/j3SpmybPvcTNwt3V5yxVQ2aEN7L/FOYfs'
    'vlQGoRAT2VcZWgfQK5vQc5Cmc+w0SOYcA7DsbyScnL1rdNgW1wkasJWvVSIbPwKDyPhD12Inh2ZStoqViADf9S2kYQOjRydtTHac'
    'jzaKOOlk7zFKrLd3/OkIry58e7C3e0pe1aOfTn9mq/KZbv/ccznrLvpyyDTli2GttOkl0M75HtbdOOWinJMsz3a1sJA2LXkuSM9Y'
    'eTaoH3M6EJO+286GvaSuALBDhBo62wSd6DFXC5yaY2+Zc45haI5ySUf7Mja6bCmVAC+ZckSRJAR7K/gUAZ4bhKkGSpEOCfuB656k'
    'oKeMinGV+YhyAG0By95jp1l5Y6PPWiuu1jKdZSlPv8KC0h8VDTLZumlIqrMdW8NNQ9h0IEXzQMUSB5nnE8O10sn0gXLsX1Gq3qgl'
    '01U4yUlDBduyoEyTGirSkUWs5KehYmuIluRQzkrqMea/TJI7SuwMvexe6JwbF1KblLxYjG+JfYazkbhNp9fjQSFVXupvs3JkzlbI'
    '8rhyXqHlN/SFHDtR7Kv8PekcNJlAVGFrvNP7Kas3NrAgpKYsGgBip8CR2kMyashpVQsswnhrdU9a24pPTFFcpYOIBZuEFFttqjw5'
    'Yc3HtGRqTMdZXq6gh7LmUhkZIcgx0xMQRVOKPbBCmHAbCXtKc5dJUjh7TCe/IWXUlGrodnjTo20KIBFXVvg45W1yx/d9wGTBcE2i'
    '1hVS65fsrjcaA6GKafTjmdH6OP8zponZhi1yNhqR33OnFT9eg+1Jn/GT1FeZHYx1Vy3wdVgARwUc4F1m86R/IOzMXOhVdjpzU86a'
    'UIaAKxM5U+17clnScLifGE+wAAxGf9SsCGewFIHfi/6wWW/k3w5Akcb5l3Hz8YKa+arBOlpDql5VTG65Arke7MNJl1PK3cXFGR0f'
    'bG+cX1yEqlEzQGLSCFkPlGoLVO3UVmXUuuKD0Q5rZ0Axo8NX3mpiq/Inpx8/7Z1++rj/trf74cP+0dsqckji1awKaoWRdKhfXVgf'
    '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'
    'BQAWAQAAudkAAAAA'
)

def make_login_qr_png(url: str) -> bytes:
    """Генерация PNG без pip, сети, Pillow и файлов на диске.

    Исходники Segno из архива выше загружаются в отдельное пространство имён.
    """
    import base64
    import zipfile
    import sys
    import types as module_types

    package_name = "_telegram_bot_bundled_segno"
    package = sys.modules.get(package_name)
    if package is None:
        package = module_types.ModuleType(package_name)
        package.__path__ = []
        package.__package__ = package_name
        sys.modules[package_name] = package
        try:
            with zipfile.ZipFile(BytesIO(base64.b64decode(_QR_ENCODER_ARCHIVE))) as archive:
                for name in ("consts", "utils", "encoder", "writers", "__init__"):
                    module_name = package_name if name == "__init__" else package_name + "." + name
                    module = package if name == "__init__" else module_types.ModuleType(module_name)
                    module.__package__ = package_name
                    module.__file__ = "<bundled-segno/" + name + ".py>"
                    sys.modules[module_name] = module
                    if name != "__init__":
                        setattr(package, name, module)
                    exec(compile(archive.read(name + ".py"), module.__file__, "exec"), module.__dict__)
        except Exception:
            for name in list(sys.modules):
                if name == package_name or name.startswith(package_name + "."):
                    sys.modules.pop(name, None)
            raise
    output = BytesIO()
    package.make_qr(url, error="m").save(output, kind="png", scale=8, border=4)
    return output.getvalue()


def parse_socks5_proxy(raw: str):
    """Адрес SOCKS5: host:port[:user:password] или socks5://user:password@host:port."""
    value = raw.strip()
    if not value or len(value) > 2048:
        raise ValueError("Укажите адрес и порт прокси")
    if value.startswith("socks5://") or value.startswith("socks5h://"):
        url = urlsplit(value)
        if url.path or url.query or url.fragment:
            raise ValueError("Уберите путь и дополнительные параметры из адреса")
        host = url.hostname
        try:
            port = url.port
        except ValueError as exc:
            raise ValueError("Некорректный порт") from exc
        username = unquote(url.username) if url.username is not None else None
        password = unquote(url.password) if url.password is not None else None
    else:
        # IPv6 доступен в формате socks5://[адрес]:порт.
        parts = value.split(":", 3)
        if len(parts) not in (2, 4):
            raise ValueError("Формат: IP:PORT или IP:PORT:LOGIN:PASSWORD")
        host = parts[0]
        try:
            port = int(parts[1])
        except ValueError as exc:
            raise ValueError("Порт должен быть числом") from exc
        username, password = (parts[2], parts[3]) if len(parts) == 4 else (None, None)
    if not host or any(c.isspace() for c in host) or "@" in host or "/" in host:
        raise ValueError("Некорректный адрес прокси")
    if port is None or not (1 <= port <= 65535):
        raise ValueError("Порт должен быть от 1 до 65535")
    if (username is None) != (password is None):
        raise ValueError("Укажите одновременно логин и пароль")
    return {"host": host, "port": port,
            "username": username or None, "password": password or None}


def proxy_summary():
    if not proxy_configured:
        return "Не настроен"
    if active_proxy_config is None:
        return "Прямое соединение (без прокси)"
    config = active_proxy_config
    auth = "с логином и паролем" if config.get("username") else "без авторизации"
    return f"SOCKS5 {config['host']}:{config['port']} ({auth})"


def proxy_keyboard():
    buttons = [
        [InlineKeyboardButton(text="🧦 Указать SOCKS5", callback_data="proxy_input")],
        [InlineKeyboardButton(text="🌍 Без прокси", callback_data="proxy_direct")],
    ]
    if proxy_configured:
        buttons.insert(0, [InlineKeyboardButton(
            text="✅ Использовать текущие настройки", callback_data="proxy_continue")])
    buttons.append([InlineKeyboardButton(text="❌ Отмена", callback_data="cancel")])
    return InlineKeyboardMarkup(inline_keyboard=buttons)


async def apply_proxy_settings(config):
    """Пересоздаём Telethon; при ошибке прокси прямой обход не используется."""
    global telethon, active_proxy_config, proxy_configured
    if broadcast_lock.locked() or export_lock.locked():
        raise RuntimeError("Идёт отправка или экспорт. Измените прокси после завершения")
    async with telethon_lock:
        if telethon.is_connected():
            await telethon.disconnect()
        save_proxy_settings(config)
        active_proxy_config = config
        proxy_configured = True
        telethon = new_telethon_client(config)


async def proxy_next_screen(message: Message, state: FSMContext):
    data = await state.get_data()
    next_screen = data.get("proxy_next", "login")
    await state.clear()
    if next_screen == "settings":
        await message.answer("✅ Настройки соединения сохранены.\n" + proxy_summary(),
                             reply_markup=main_keyboard())
    else:
        await message.answer("✅ Выбран способ соединения: " + proxy_summary() +
                             "\n\nТеперь выберите способ входа:",
                             reply_markup=login_keyboard())


@router.callback_query(F.data.in_({"proxy_input", "proxy_direct", "proxy_continue"}))
async def proxy_choice_callback(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    if not isinstance(callback.message, Message) or callback.message.chat.type != "private":
        await callback.answer("Откройте личный чат с ботом.", show_alert=True)
        return
    if broadcast_lock.locked() or export_lock.locked():
        await callback.answer("Сначала завершите текущую операцию.", show_alert=True)
        return
    await callback.answer()
    await stop_qr_login()
    if callback.data == "proxy_input":
        await state.set_state(LoginStates.waiting_proxy)
        await callback.message.answer(
            "🧦 Отправьте SOCKS5-прокси одним сообщением.\n\n"
            "Поддерживаемые форматы:\n"
            "`1.2.3.4:1080`\n"
            "`1.2.3.4:1080:login:password`\n"
            "`socks5://login:password@host:1080`\n\n"
            "Сообщение с данными прокси будет удалено, если Telegram разрешит. "
            "Не используйте общий чат.",
            parse_mode=ParseMode.MARKDOWN,
            reply_markup=cancel_keyboard(),
        )
        return
    if callback.data == "proxy_continue":
        if not proxy_configured:
            await callback.message.answer("Сначала выберите прокси или прямое соединение.",
                                          reply_markup=proxy_keyboard())
            return
        await proxy_next_screen(callback.message, state)
        return
    try:
        await apply_proxy_settings(None)
    except Exception as exc:
        await callback.message.answer(f"❌ Не удалось изменить соединение: {type(exc).__name__}",
                                      reply_markup=proxy_keyboard())
        return
    await proxy_next_screen(callback.message, state)


@router.message(LoginStates.waiting_proxy)
async def proxy_input_handler(message: Message, state: FSMContext):
    if not message.from_user or not is_admin(message.from_user.id):
        return
    if message.chat.type != "private":
        return
    raw = message.text or ""
    # Скрываем логин и пароль из истории чата, насколько это позволяет Bot API.
    with suppress(Exception):
        await message.delete()
    try:
        config = parse_socks5_proxy(raw)
    except ValueError as exc:
        await message.answer(f"❌ {exc}\nПопробуйте ещё раз.", reply_markup=cancel_keyboard())
        return
    try:
        await apply_proxy_settings(config)
    except Exception as exc:
        logger.exception("Не удалось применить SOCKS5")
        await message.answer("❌ Не удалось применить прокси: " + connection_error_message(exc),
                             reply_markup=cancel_keyboard())
        return
    await proxy_next_screen(message, state)


def login_keyboard():
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="📱 По номеру телефона", callback_data="login_phone")],
        [InlineKeyboardButton(text="🔳 По QR-коду", callback_data="login_qr")],
        [InlineKeyboardButton(text="Отмена", callback_data="cancel")],
    ])


def qr_keyboard():
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="🔄 Новый QR-код", callback_data="login_qr")],
        [InlineKeyboardButton(text="Отмена", callback_data="cancel")],
    ])


async def stop_qr_login():
    global qr_login_task
    async with qr_control_lock:
        task = qr_login_task
        if task is not None and task is not asyncio.current_task():
            if not task.done():
                task.cancel()
            with suppress(asyncio.CancelledError, Exception):
                await task
            if qr_login_task is task:
                qr_login_task = None


async def run_qr_login(message: Message, state: FSMContext):
    global qr_login_task
    photo = None
    waiter = None
    try:
        async with telethon_lock:
            await ensure_telethon_connected()
            if await telethon.is_user_authorized():
                await state.clear()
                await message.answer("✅ Аккаунт уже подключён.", reply_markup=main_keyboard())
                return
            qr = await telethon.qr_login()
            # Регистрируем ожидание ДО показа кода, чтобы не пропустить сканирование.
            waiter = asyncio.create_task(qr.wait())
            await asyncio.sleep(0)
            png_bytes = make_login_qr_png(qr.url)
            photo = await message.answer_photo(
                BufferedInputFile(png_bytes, filename="telegram_login_qr.png"),
                caption=("🔳 Вход в ваш Telegram-аккаунт\n\n"
                         "Откройте это изображение на другом экране. В Telegram на телефоне: "
                         "Настройки → Устройства → Подключить устройство. Отсканируйте QR-код "
                         "и подтвердите вход.\nКод действует недолго. Для обновления нажмите «Новый QR-код»."),
                reply_markup=qr_keyboard())
            try:
                me = await waiter
            except SessionPasswordNeededError:
                await state.set_state(LoginStates.waiting_password)
                await message.answer("🔐 QR-код принят. Отправьте пароль двухэтапной защиты (2FA).",
                                     reply_markup=cancel_keyboard())
                return
            await state.clear()
            await message.answer(f"✅ Вход по QR-коду выполнен.\nID: {me.id}\nUsername: @{me.username or '-'}",
                                 reply_markup=main_keyboard())
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        await state.clear()
        await message.answer("⌛ QR-код истёк. Нажмите «По QR-коду», чтобы получить новый.",
                             reply_markup=login_keyboard())
    except Exception as exc:
        await state.clear()
        logger.exception("Ошибка входа по QR")
        with suppress(Exception):
            await message.answer("❌ Не удалось выполнить вход по QR: " + connection_error_message(exc),
                                 reply_markup=login_keyboard())
    finally:
        if waiter is not None:
            if not waiter.done():
                waiter.cancel()
            with suppress(asyncio.CancelledError, Exception):
                await waiter
        if photo is not None:
            with suppress(Exception):
                await photo.delete()
        if qr_login_task is asyncio.current_task():
            qr_login_task = None


@router.callback_query(F.data == "login")
async def login_method_callback(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    if not isinstance(callback.message, Message) or callback.message.chat.type != "private":
        await callback.answer("Откройте личный чат с ботом.", show_alert=True)
        return
    await callback.answer()
    await stop_qr_login()
    await state.clear()
    await state.update_data(proxy_next="login")
    await callback.message.answer(
        "🌐 Перед входом выберите соединение для Telegram-аккаунта.\n"
        "Текущие настройки: " + proxy_summary(), reply_markup=proxy_keyboard())


@router.callback_query(F.data == "proxy_settings")
async def proxy_settings_callback(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    if not isinstance(callback.message, Message) or callback.message.chat.type != "private":
        await callback.answer("Откройте личный чат с ботом.", show_alert=True)
        return
    await callback.answer()
    await stop_qr_login()
    await state.clear()
    await state.update_data(proxy_next="settings")
    await callback.message.answer("🌐 Настройки соединения Telegram-аккаунта:\n" +
                                  proxy_summary(), reply_markup=proxy_keyboard())


@router.callback_query(F.data == "login_qr")
async def login_qr_callback(callback: CallbackQuery, state: FSMContext):
    global qr_login_task
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    if not isinstance(callback.message, Message) or callback.message.chat.type != "private":
        await callback.answer("Откройте личный чат с ботом.", show_alert=True)
        return
    await callback.answer()
    if not proxy_configured:
        await callback.message.answer("Сначала выберите соединение:", reply_markup=proxy_keyboard())
        return
    await stop_qr_login()
    async with qr_control_lock:
        # Второй быстрый клик не запускает параллельную авторизацию.
        if qr_login_task is not None and not qr_login_task.done():
            return
        await state.clear()
        await state.set_state(LoginStates.waiting_qr)
        qr_login_task = asyncio.create_task(run_qr_login(callback.message, state))


@router.callback_query(F.data == "login_phone")
async def login_callback(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return
    await callback.answer()
    if not proxy_configured:
        await callback.message.answer("Сначала выберите соединение:", reply_markup=proxy_keyboard())
        return
    await stop_qr_login()
    await state.clear()
    try:
        async with telethon_lock:
            await ensure_telethon_connected()
            authorized = await telethon.is_user_authorized()
            me = await telethon.get_me() if authorized else None
        if authorized:
            await callback.message.edit_text(
                f"✅ Аккаунт уже подключён.\nID: {me.id}\n"
                f"Username: @{me.username or '-'}", reply_markup=main_keyboard())
            return
        await state.set_state(LoginStates.waiting_phone)
        await callback.message.edit_text(
            "📱 Отправьте номер телефона аккаунта.\nПример: +79991234567",
            reply_markup=cancel_keyboard())
    except Exception as exc:
        logger.exception("Ошибка подключения при входе")
        await callback.message.answer(
            "❌ Ошибка подключения: " + connection_error_message(exc),
            reply_markup=main_keyboard())


@router.message(LoginStates.waiting_phone)
async def login_phone_handler(message: Message, state: FSMContext):
    if not is_admin(message.from_user.id):
        return

    phone = (message.text or "").strip()

    if not phone.startswith("+"):
        await message.answer(
            "❌ Номер должен начинаться с +.\n"
            "Пример: +79991234567"
        )
        return

    try:
        async with telethon_lock:
            await ensure_telethon_connected()
            result = await telethon.send_code_request(phone)

        await state.update_data(
            phone=phone,
            phone_code_hash=result.phone_code_hash,
        )

        await state.set_state(LoginStates.waiting_code)

        await message.answer(
            "🔢 Код отправлен Telegram.\n\n"
            "Отправьте код сюда.\n"
            "Можно вводить как `12345`.",
            reply_markup=cancel_keyboard(),
            parse_mode=ParseMode.MARKDOWN,
        )

    except telethon_errors.PhoneNumberInvalidError:
        await message.answer("❌ Telegram считает этот номер некорректным.")

    except Exception as e:
        logger.exception("Ошибка отправки кода")
        await message.answer(
            f"❌ Ошибка отправки кода:\n{type(e).__name__}: {e}"
        )


@router.message(LoginStates.waiting_code)
async def login_code_handler(message: Message, state: FSMContext):
    if not is_admin(message.from_user.id):
        return

    code = "".join(
        ch for ch in (message.text or "") if ch.isdigit()
    )

    if not code:
        await message.answer("❌ Отправьте код цифрами.")
        return

    data = await state.get_data()
    phone = data.get("phone")
    phone_code_hash = data.get("phone_code_hash")

    try:
        async with telethon_lock:
            await ensure_telethon_connected()

            await telethon.sign_in(
                phone=phone,
                code=code,
                phone_code_hash=phone_code_hash,
            )

        await state.clear()

        me = await telethon.get_me()

        await message.answer(
            "✅ Аккаунт успешно подключён.\n\n"
            f"ID: {me.id}\n"
            f"Username: @{me.username if me.username else '-'}",
            reply_markup=main_keyboard(),
        )

    except SessionPasswordNeededError:
        await state.set_state(LoginStates.waiting_password)

        await message.answer(
            "🔐 На аккаунте включена двухэтапная аутентификация.\n\n"
            "Отправьте пароль 2FA:",
            reply_markup=cancel_keyboard(),
        )

    except telethon_errors.PhoneCodeInvalidError:
        await message.answer("❌ Неверный код. Попробуйте ещё раз.")

    except telethon_errors.PhoneCodeExpiredError:
        await state.clear()
        await message.answer(
            "❌ Код истёк. Начните вход заново.",
            reply_markup=main_keyboard(),
        )

    except Exception as e:
        logger.exception("Ошибка авторизации по коду")
        await message.answer(
            f"❌ Ошибка входа:\n{type(e).__name__}: {e}"
        )


@router.message(LoginStates.waiting_password)
async def login_password_handler(message: Message, state: FSMContext):
    if not is_admin(message.from_user.id):
        return

    password = message.text or ""

    try:
        async with telethon_lock:
            await telethon.sign_in(password=password)

        await state.clear()

        me = await telethon.get_me()

        await message.answer(
            "✅ Аккаунт успешно подключён.\n\n"
            f"ID: {me.id}\n"
            f"Username: @{me.username if me.username else '-'}",
            reply_markup=main_keyboard(),
        )

    except telethon_errors.PasswordHashInvalidError:
        await message.answer("❌ Неверный пароль 2FA. Попробуйте ещё раз.")

    except Exception as e:
        logger.exception("Ошибка 2FA")
        await message.answer(
            f"❌ Ошибка 2FA:\n{type(e).__name__}: {e}"
        )


@router.callback_query(F.data == "account_status")
async def account_status_callback(callback: CallbackQuery):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    try:
        async with telethon_lock:
            await ensure_telethon_connected()

            if not await telethon.is_user_authorized():
                text = "❌ Telethon-аккаунт не подключён."
            else:
                me = await telethon.get_me()

                text = (
                    "✅ Telethon-аккаунт подключён.\n\n"
                    f"ID: {me.id}\n"
                    f"Имя: {getattr(me, 'first_name', '') or '-'}\n"
                    f"Username: @{me.username if me.username else '-'}"
                )

    except Exception as e:
        text = f"❌ Ошибка проверки аккаунта:\n{e}"

    await callback.message.edit_text(
        text,
        reply_markup=main_keyboard(),
    )

    await callback.answer()


@router.callback_query(F.data == "logout")
async def logout_callback(callback: CallbackQuery, state: FSMContext):
    global telethon
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    if broadcast_lock.locked():
        await callback.answer("Дождитесь завершения отправки.", show_alert=True)
        return
    await callback.answer()
    await stop_qr_login()
    await state.clear()

    try:
        async with telethon_lock:
            await ensure_telethon_connected()

            if await telethon.is_user_authorized():
                logged_out = await telethon.log_out()
                if not logged_out:
                    raise RuntimeError("Telegram не подтвердил выход. Повторите попытку.")
                telethon = new_telethon_client(active_proxy_config)

        await callback.message.edit_text(
            "✅ Аккаунт отключён.",
            reply_markup=main_keyboard(),
        )

    except Exception as e:
        await callback.message.edit_text(
            f"❌ Не удалось выйти:\n{e}",
            reply_markup=main_keyboard(),
        )



# ============================================================
# ПАРСЕР ГРУПП ИЗ TELETHON-АККАУНТА
# ============================================================

@router.callback_query(F.data == "parse_groups")
async def parse_groups_callback(callback: CallbackQuery):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    if not await telethon_authorized():
        await callback.answer(
            "Сначала подключите Telethon-аккаунт.",
            show_alert=True,
        )
        return

    await callback.answer()

    with suppress(Exception):
        await callback.message.edit_text(
            "🔎 Проверяю группы в подключённом аккаунте..."
        )

    try:
        group_ids = []

        async with telethon_lock:
            await ensure_telethon_connected()

            async for dialog in telethon.iter_dialogs():
                # dialog.is_group == True для обычных групп и супергрупп.
                if dialog.is_group:
                    group_ids.append(int(dialog.id))

        # На всякий случай убираем дубликаты, сохраняя порядок.
        group_ids = list(dict.fromkeys(group_ids))

        if not group_ids:
            await callback.message.edit_text(
                "ℹ️ В аккаунте не найдено групп или супергрупп.",
                reply_markup=main_keyboard(),
            )
            return

        ids_text = "\n".join(str(chat_id) for chat_id in group_ids)

        await callback.message.edit_text(
            f"✅ Найдено групп: {len(group_ids)}\n\n"
            "ID отправляю ниже, каждый с новой строки:",
            reply_markup=main_keyboard(),
        )

        # Лимит Telegram — 4096 символов. Режем строго по строкам,
        # чтобы ни один ID не разрывался пополам.
        chunk = ""
        for line in ids_text.splitlines():
            candidate = line if not chunk else f"{chunk}\n{line}"
            if len(candidate) > 4000:
                await bot.send_message(callback.from_user.id, chunk)
                chunk = line
            else:
                chunk = candidate

        if chunk:
            await bot.send_message(callback.from_user.id, chunk)

    except Exception as e:
        logger.exception("Ошибка парсинга групп")
        await callback.message.edit_text(
            "❌ Не удалось получить список групп.\n\n"
            f"{type(e).__name__}: {e}",
            reply_markup=main_keyboard(),
        )


# ============================================================
# ДОБАВЛЕНИЕ ГРУПП
# ============================================================

@router.callback_query(F.data == "add_groups")
async def add_groups_callback(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    if not await telethon_authorized():
        await callback.answer(
            "Сначала подключите Telethon-аккаунт.",
            show_alert=True,
        )
        return

    await state.set_state(AddGroupsStates.waiting_ids)

    await callback.message.edit_text(
        "➕ Отправьте ID групп/каналов списком.\n\n"
        "Можно по одному ID в строке:\n"
        "-1001234567890\n"
        "-1009876543210\n\n"
        "Либо через пробел или запятую.\n\n"
        "Аккаунт Telethon должен иметь доступ к этим чатам.",
        reply_markup=cancel_keyboard(),
    )

    await callback.answer()


@router.message(AddGroupsStates.waiting_ids)
async def add_groups_ids_handler(message: Message, state: FSMContext):
    if not is_admin(message.from_user.id):
        return

    raw = (message.text or "").strip()

    if not raw:
        await message.answer("❌ Отправьте хотя бы один ID.")
        return

    normalized = raw.replace(",", " ").replace(";", " ")

    ids = []
    invalid = []

    for part in normalized.split():
        try:
            chat_id = int(part)

            if chat_id not in ids:
                ids.append(chat_id)

        except ValueError:
            invalid.append(part)

    if not ids:
        await message.answer(
            "❌ Не найдено ни одного корректного числового ID."
        )
        return

    added = []
    failed = []

    for chat_id in ids:
        try:
            async with telethon_lock:
                await ensure_telethon_connected()
                entity = await telethon.get_entity(chat_id)

            title = (
                getattr(entity, "title", None)
                or getattr(entity, "first_name", None)
                or str(chat_id)
            )

            add_group(chat_id, title)
            added.append((chat_id, title))

        except Exception as e:
            failed.append((chat_id, f"{type(e).__name__}: {e}"))

    await state.clear()

    lines = [
        "✅ Добавление завершено.",
        "",
        f"Добавлено/обновлено: {len(added)}",
        f"Ошибок: {len(failed)}",
    ]

    if added:
        lines.append("")
        lines.append("Добавлены:")
        for chat_id, title in added[:20]:
            lines.append(f"• {title} — {chat_id}")

    if failed:
        lines.append("")
        lines.append("Не удалось добавить:")
        for chat_id, error in failed[:10]:
            lines.append(f"• {chat_id}: {error}")

    if invalid:
        lines.append("")
        lines.append(
            "Пропущены некорректные значения: "
            + ", ".join(invalid[:10])
        )

    await message.answer(
        "\n".join(lines),
        reply_markup=main_keyboard(),
    )


# ============================================================
# СПИСОК / УДАЛЕНИЕ ГРУПП
# ============================================================

@router.callback_query(F.data == "groups_list")
async def groups_list_callback(callback: CallbackQuery):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    groups = get_groups()

    if not groups:
        await callback.message.edit_text(
            "📋 Список групп пуст.",
            reply_markup=main_keyboard(),
        )
        await callback.answer()
        return

    keyboard = []

    lines = [
        f"📋 Добавлено групп: {len(groups)}",
        "",
    ]

    for index, row in enumerate(groups, start=1):
        chat_id = row["chat_id"]
        title = row["title"] or str(chat_id)

        lines.append(
            f"{index}. {title}\n"
            f"   ID: {chat_id}"
        )

        keyboard.append([
            InlineKeyboardButton(
                text=f"🗑 {index}. {title[:25]}",
                callback_data=f"delete_group:{chat_id}",
            )
        ])

    keyboard.append([
        InlineKeyboardButton(
            text="⬅️ Назад",
            callback_data="back_main",
        )
    ])

    text = "\n".join(lines)

    # Telegram ограничивает длину одного сообщения.
    if len(text) > 3900:
        text = (
            f"📋 Добавлено групп: {len(groups)}\n\n"
            "Список слишком длинный для одного сообщения. "
            "Используйте кнопки ниже для удаления."
        )

    await callback.message.edit_text(
        text,
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=keyboard,
        ),
    )

    await callback.answer()


@router.callback_query(F.data.startswith("delete_group:"))
async def delete_group_callback(callback: CallbackQuery):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    chat_id = int(callback.data.split(":", 1)[1])
    delete_group(chat_id)

    await callback.answer("Удалено.")

    groups = get_groups()

    if not groups:
        await callback.message.edit_text(
            "📋 Список групп пуст.",
            reply_markup=main_keyboard(),
        )
        return

    keyboard = []
    lines = [
        f"📋 Добавлено групп: {len(groups)}",
        "",
    ]

    for index, row in enumerate(groups, start=1):
        title = row["title"] or str(row["chat_id"])
        chat_id = row["chat_id"]

        lines.append(
            f"{index}. {title}\n"
            f"   ID: {chat_id}"
        )

        keyboard.append([
            InlineKeyboardButton(
                text=f"🗑 {index}. {title[:25]}",
                callback_data=f"delete_group:{chat_id}",
            )
        ])

    keyboard.append([
        InlineKeyboardButton(
            text="⬅️ Назад",
            callback_data="back_main",
        )
    ])

    text = "\n".join(lines)

    if len(text) > 3900:
        text = (
            f"📋 Добавлено групп: {len(groups)}\n\n"
            "Список слишком длинный для одного сообщения."
        )

    await callback.message.edit_text(
        text,
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=keyboard,
        ),
    )


@router.callback_query(F.data == "back_main")
async def back_main_callback(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    await state.clear()

    await callback.message.edit_text(
        "⚙️ Главное меню:",
        reply_markup=main_keyboard(),
    )

    await callback.answer()


# ============================================================
# РАССЫЛКА
# ============================================================

@router.callback_query(F.data == "broadcast")
async def broadcast_callback(callback: CallbackQuery, state: FSMContext):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    if broadcast_lock.locked():
        await callback.answer(
            "Рассылка уже выполняется.",
            show_alert=True,
        )
        return

    if not await telethon_authorized():
        await callback.answer(
            "Сначала подключите Telethon-аккаунт.",
            show_alert=True,
        )
        return

    groups = get_groups()
    async with telethon_lock:
        me = await telethon.get_me()
        channel = get_target_channel(me.id) if me else None
    if not channel:
        await callback.answer(
            "Сначала нажмите «Выбрать канал».",
            show_alert=True,
        )
        return

    await state.set_state(BroadcastStates.waiting_message)

    await callback.message.edit_text(
        "📨 Отправьте сообщение для рассылки.\n\n"
        "Поддерживается:\n"
        "• текст\n"
        "• фото + подпись\n"
        "• видео + подпись\n"
        "• GIF\n"
        "• документ\n"
        "• аудио\n"
        "• голосовое\n\n"
        "После этого появится подтверждение.",
        reply_markup=cancel_keyboard(),
    )

    await callback.answer()


@router.message(BroadcastStates.waiting_message)
async def broadcast_message_handler(message: Message, state: FSMContext):
    if not is_admin(message.from_user.id):
        return

    supported = (
        message.text is not None
        or message.photo
        or message.video
        or message.animation
        or message.document
        or message.audio
        or message.voice
    )

    if not supported:
        await message.answer(
            "❌ Этот тип сообщения пока не поддерживается.\n"
            "Отправьте текст, фото, видео, GIF, документ, аудио или голосовое."
        )
        return

    pending_messages[
        (message.chat.id, message.message_id)
    ] = message

    await state.update_data(
        broadcast_chat_id=message.chat.id,
        broadcast_message_id=message.message_id,
    )

    await state.set_state(BroadcastStates.waiting_confirm)

    async with telethon_lock:
        await ensure_telethon_connected()
        me = await telethon.get_me()
        channel = get_target_channel(me.id) if me else None
    if not channel:
        await state.clear()
        pending_messages.pop((message.chat.id, message.message_id), None)
        await message.answer("Сначала выберите канал.", reply_markup=main_keyboard())
        return
    await state.update_data(target_account_id=me.id, target_channel_id=channel["chat_id"])
    groups_count = sum(row["chat_id"] != channel["chat_id"] for row in get_groups())
    await message.answer(
        f"Подтвердите отправку.\n\n📢 Канал: {channel['title']} ({channel['chat_id']})\n"
        f"💬 Дополнительно групп: {groups_count}\n\n"
        "В канал будет опубликовано сообщение, в группы — переслано из «Избранного».",
        reply_markup=confirm_broadcast_keyboard(),
    )


@router.callback_query(
    BroadcastStates.waiting_confirm,
    F.data == "broadcast_confirm",
)
async def broadcast_confirm_callback(
    callback: CallbackQuery,
    state: FSMContext,
):
    if not is_admin(callback.from_user.id):
        await callback.answer("Нет доступа.", show_alert=True)
        return

    if broadcast_lock.locked():
        await callback.answer(
            "Рассылка уже выполняется.",
            show_alert=True,
        )
        return

    data = await state.get_data()

    source_chat_id = data.get("broadcast_chat_id")
    source_message_id = data.get("broadcast_message_id")

    if not source_chat_id or not source_message_id:
        await state.clear()
        await callback.message.edit_text(
            "❌ Исходное сообщение потеряно. Начните заново.",
            reply_markup=main_keyboard(),
        )
        await callback.answer()
        return

    # Aiogram не даёт произвольно запросить старое сообщение через Bot API,
    # поэтому сохраняем объект Message в простом кеше на этапе callback
    # через глобальный словарь pending_messages.
    source_message = pending_messages.get(
        (source_chat_id, source_message_id)
    )

    if source_message is None:
        await state.clear()
        await callback.message.edit_text(
            "❌ Не удалось найти исходное сообщение в памяти.\n"
            "Отправьте его заново.",
            reply_markup=main_keyboard(),
        )
        await callback.answer()
        return

    await state.clear()

    await callback.message.edit_text(
        "🚀 Рассылка запущена...",
    )

    await callback.answer()

    try:
        result = await perform_broadcast_from_message(
            source_message, data["target_account_id"], data["target_channel_id"]
        )

        text = (
            "✅ Рассылка завершена.\n\n"
            f"💬 Группы: {result['group_ok']} успешно, "
            f"{result['group_fail']} ошибок\n"
            "📢 В выбранный канал опубликовано сообщение."
        )

        if result["group_errors"]:
            text += "\n\nПервые ошибки групп:\n"
            text += "\n".join(
                f"• {x}" for x in result["group_errors"][:5]
            )

        await callback.message.edit_text(
            text,
            reply_markup=main_keyboard(),
        )

    except Exception as e:
        logger.exception("Ошибка полной рассылки")

        await callback.message.edit_text(
            "❌ Отправка остановлена из-за ошибки. Перед повтором проверьте канал: сообщение могло быть опубликовано.\n\n"
            f"{type(e).__name__}: {e}",
            reply_markup=main_keyboard(),
        )

    finally:
        pending_messages.pop(
            (source_chat_id, source_message_id),
            None,
        )


# ============================================================
# КЕШ ИСХОДНОГО СООБЩЕНИЯ ДЛЯ РАССЫЛКИ
# ============================================================

pending_messages = {}


# ============================================================
# ЗАПУСК
# ============================================================

async def on_startup():
    init_db()
    os.makedirs(DOWNLOAD_DIR, exist_ok=True)

    if not proxy_configured:
        logger.info("Telethon ожидает выбора SOCKS5/прямого соединения в панели бота")
        return

    try:
        await ensure_telethon_connected()

        if await telethon.is_user_authorized():
            me = await telethon.get_me()
            logger.info(
                "Telethon авторизован: %s (%s)",
                getattr(me, "username", None),
                me.id,
            )
        else:
            logger.info(
                "Telethon пока не авторизован. "
                "Используйте кнопку входа в боте."
            )

    except Exception:
        logger.exception(
            "Не удалось подключить Telethon при запуске"
        )


async def on_shutdown():
    await stop_qr_login()
    with suppress(Exception):
        await telethon.disconnect()

    with suppress(Exception):
        await bot.session.close()


async def main():
    await on_startup()

    try:
        await dp.start_polling(
            bot,
            allowed_updates=dp.resolve_used_update_types(),
        )
    finally:
        await on_shutdown()


if __name__ == "__main__":
    asyncio.run(main())