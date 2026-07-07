import subprocess
import hashlib
import datetime

def generate_key(machine_code):
    """
    Generate activation key from machine code
    Follows C# bj() method exactly:
    - Takes chars from index length-9 to length-1 (8 chars)
    - XORs each char with 'o'
    """
    if len(machine_code) < 9:
        raise ValueError("Machine code must be at least 9 characters long")
        
    # Get the 8 chars sequence (same as C# substring)
    text = machine_code[-9:-1]
    
    # XOR with 'o' and convert to string
    key = ""
    for c in text:
        key += str(ord(c) ^ ord('o'))
    
    return key

print(generate_key("MAAA2HKMAV"))