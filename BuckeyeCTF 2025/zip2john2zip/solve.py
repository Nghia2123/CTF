hash_string = open("hash.txt", "r").read().strip()

p = hash_string.split('$')[2].split('*')

# Parse according to zip2john.c format
# C*B*[DT*MT{CL*UL*CR*OF*OX}*CT*DL*CS*TC*DA]*
C = int(p[0]) 
B = int(p[1])
DT = int(p[2])
MT = int(p[3])
CL = int(p[4], 16) # length compressed
UL = int(p[5], 16) # length uncompressed
CR = int(p[6], 16) # CRC32
OF = int(p[7], 16)
OX = int(p[8], 16)
CT = int(p[9], 16)
DL = int(p[10], 16)
CS = int(p[11], 16) # checksum
TC = int(p[12], 16) # timestamp checksum
DA = p[13] # encrypted data

def build_zip_struct():
    import struct
    
    encrypted_data = bytes.fromhex(DA)
    
    # Build local file header
    local_file_header = bytearray()
    local_file_header += b'PK\x03\x04' # signature
    local_file_header += struct.pack('<H', 20) # version needed to extract
    local_file_header += struct.pack('<H', 1) # bit flag (encrypted)
    local_file_header += struct.pack('<H', 0) # compression method
    local_file_header += struct.pack('<H', TC) # last mod time
    local_file_header += struct.pack('<H', CS) # last mod date
    local_file_header += struct.pack('<I', CR) # CRC32
    local_file_header += struct.pack('<I', CL) # compressed size
    local_file_header += struct.pack('<I', UL) # uncompressed size
    local_file_header += struct.pack('<H', len("flag.txt")) # file name length
    local_file_header += struct.pack('<H', 0) # extra field length
    local_file_header += b'flag.txt'
    
    # Build central directory header
    central_directory_header = bytearray()
    central_directory_header += b'PK\x01\x02' # signature
    central_directory_header += struct.pack('<H', 20) # version made by
    central_directory_header += struct.pack('<H', 20) # version needed to extract
    central_directory_header += struct.pack('<H', 1) # Bit flag (encrypted)
    central_directory_header += struct.pack('<H', 0) # compression method
    central_directory_header += struct.pack('<H', TC) # last mod time
    central_directory_header += struct.pack('<H', CS) # last mod date
    central_directory_header += struct.pack('<I', CR) # CRC32
    central_directory_header += struct.pack('<I', CL) # compressed size
    central_directory_header += struct.pack('<I', UL) # uncompressed size
    central_directory_header += struct.pack('<H', len("flag.txt")) # file name length
    central_directory_header += struct.pack('<H', 0) # extra field length
    central_directory_header += struct.pack('<H', 0) # file comment length
    central_directory_header += struct.pack('<H', 0) # disk number start
    central_directory_header += struct.pack('<H', 0) # internal file attributes
    central_directory_header += struct.pack('<I', 0) # external file attributes
    central_directory_header += struct.pack('<I', 0) # relative offset of local header
    central_directory_header += b'flag.txt'
    
    # Build end of central directory record
    end_of_central_directory = bytearray()
    end_of_central_directory += b'PK\x05\x06' # signature
    end_of_central_directory += struct.pack('<H', 0) # number of this disk
    end_of_central_directory += struct.pack('<H', 0) # disk where central directory starts
    end_of_central_directory += struct.pack('<H', 1) # number of central directory records on this disk
    end_of_central_directory += struct.pack('<H', 1) # total number of central directory records
    end_of_central_directory += struct.pack('<I', len(central_directory_header)) # size of central directory
    end_of_central_directory += struct.pack('<I', len(local_file_header) + len(encrypted_data)) # offset of start of central directory
    end_of_central_directory += struct.pack('<H', 0) # zip file comment length
    
    zip_data = local_file_header + encrypted_data + central_directory_header + end_of_central_directory
    return zip_data

with open("flag.zip", "wb") as f:
    f.write(build_zip_struct())
