import struct
import json
import zlib
import hashlib

HOST = '127.0.0.1'
PORT = 9005
BUFFER_SIZE = 4096

# --- Extra (Bonus) settings ---
DEFAULT_PARALLEL_WINDOW = 4  
DEFAULT_MAX_UPLOAD_KBPS = 0  

# Cmd(1B) + Seq(4B) + TransferID(4B) + DataLen(4B) + CRC32(4B) = 17 Bytes
HEADER_FORMAT = "!B I I I I"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

CMD_LOGIN = 1
CMD_REGISTER = 2
CMD_LIST_USERS = 3
CMD_REQ_FILE = 4     
CMD_RES_FILE = 5      
CMD_FILE_CHUNK = 6    
CMD_ACK = 7           
CMD_NACK = 8          
CMD_FINISH = 9        
CMD_PENDING_TRANSFERS = 10  

# --- Bonus commands ---
CMD_PUBKEY = 11         
CMD_VOICE_CALL_REQ = 12  
CMD_VOICE_CALL_RES = 13 
CMD_VOICE_DATA = 14  
CMD_VOICE_END = 15     

CMD_ERROR = 99
CMD_OK = 100


def recv_all(sock, n: int):
    data = b''
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data += packet
    return data


def create_packet(cmd: int, data, seq: int = 0, tid: int = 0) -> bytes:
    if isinstance(data, str):
        data = data.encode('utf-8')
    elif isinstance(data, dict):
        data = json.dumps(data).encode('utf-8')
    elif data is None:
        data = b""
    elif not isinstance(data, (bytes, bytearray)):
        data = str(data).encode('utf-8')

    checksum = zlib.crc32(data) & 0xffffffff
    header = struct.pack(HEADER_FORMAT, cmd, seq, tid, len(data), checksum)
    return header + data


def parse_packet(sock):

    header_data = recv_all(sock, HEADER_SIZE)
    if not header_data:
        return None, 0, 0, None

    cmd, seq, tid, length, received_crc = struct.unpack(HEADER_FORMAT, header_data)

    if length > 0:
        data = recv_all(sock, length)
        if not data:
            return None, 0, 0, None

        calculated_crc = zlib.crc32(data) & 0xffffffff
        if received_crc != calculated_crc:
            raise ValueError(f"CRC_FAIL|{seq}|{tid}")
    else:
        data = b""

    return cmd, seq, tid, data


def calculate_sha256(file_path: str) -> str:
    sha = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha.update(chunk)
    return sha.hexdigest()
