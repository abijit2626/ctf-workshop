# Crack the Hash starter script. Plain Python 3, nothing to install.
# Put it in the same folder as wordlist.txt, fill in the blank, then run:
#   python3 hash_starter.py
import hashlib

TARGET = "385bb4749385727ed5727642eae2f964"  # o.brandt's hash from vault_dump.txt

with open("wordlist.txt", encoding="utf-8") as f:
    for line in f:
        word = line.strip()
        guess = hashlib.md5(____).hexdigest()  # TODO: MD5 needs bytes, not text
        if guess == TARGET:
            print("Password found:", word)
            break
    else:
        print("No match. Check the blank and try again.")
