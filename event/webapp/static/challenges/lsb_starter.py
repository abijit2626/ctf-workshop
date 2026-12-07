# LSB starter script. Needs Pillow (sudo apt install python3-pil).
# Put it in the same folder as 04_lsb.png, fill in the blank, then run:
#   python3 lsb_starter.py
from PIL import Image

img = Image.open("04_lsb.png").convert("RGB")
bits = ""
for y in range(img.height):
    for x in range(img.width):
        for value in img.getpixel((x, y)):
            bits += str(____)  # TODO: get the LAST bit of value

text = "".join(chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits) - 7, 8))
print(text.split("@@END@@")[0][:200])
