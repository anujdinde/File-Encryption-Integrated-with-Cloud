import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import threading
import os, struct
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from pydrive2.auth import GoogleAuth
from pydrive2.drive import GoogleDrive

MAGIC = b'FE01'
SALT_SIZE = 16
NONCE_SIZE = 12
KDF_ITERS = 200_000


def derive_key(password: bytes, salt: bytes, iterations: int = KDF_ITERS, length: int = 32) -> bytes:
    """Derive AES key from password using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        iterations=iterations,
        backend=default_backend()
    )
    return kdf.derive(password)


def encrypt_file(in_path, out_path, password):
    """Encrypt file using AES-GCM."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password.encode(), salt)
    aesgcm = AESGCM(key)

    with open(in_path, "rb") as f:
        plaintext = f.read()
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    header = MAGIC + struct.pack(">I", KDF_ITERS) + salt + nonce
    with open(out_path, "wb") as f:
        f.write(header + ciphertext)


def decrypt_file(in_path, out_path, password):
    """Decrypt file using AES-GCM."""
    with open(in_path, "rb") as f:
        header = f.read(4 + 4 + SALT_SIZE + NONCE_SIZE)
        if len(header) < 4 + 4 + SALT_SIZE + NONCE_SIZE:
            raise ValueError("File too short / corrupted")

        magic = header[:4]
        if magic != MAGIC:
            raise ValueError("Bad file format")

        iterations = struct.unpack(">I", header[4:8])[0]
        salt = header[8:8 + SALT_SIZE]
        nonce = header[8 + SALT_SIZE:8 + SALT_SIZE + NONCE_SIZE]
        ciphertext = f.read()

    key = derive_key(password.encode(), salt, iterations)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception:
        raise ValueError("Decryption failed (wrong password or corrupted file).")

    with open(out_path, "wb") as f:
        f.write(plaintext)


def upload_to_drive(file_path):
    """Uploads encrypted file to Google Drive."""
    try:
        gauth = GoogleAuth()
        gauth.LocalWebserverAuth()  
        drive = GoogleDrive(gauth)

        file_name = os.path.basename(file_path)
        gfile = drive.CreateFile({'title': file_name})
        gfile.SetContentFile(file_path)
        gfile.Upload()

        messagebox.showinfo("Upload Success", f"Uploaded '{file_name}' to Google Drive.")
    except Exception as e:
        messagebox.showerror("Upload Error", str(e))


def select_file():
    filepath = filedialog.askopenfilename()
    if filepath:
        entry_file.delete(0, tk.END)
        entry_file.insert(0, filepath)


def run_with_spinner(task_func, *args):
    """Run encryption/decryption with spinner in background thread."""
    progress_bar.grid(row=3, column=0, columnspan=3, pady=10)
    progress_bar.start(10)
    root.update()

    def task():
        try:
            task_func(*args)
        except Exception as e:
            root.after(0, lambda: messagebox.showerror("Error", str(e)))
        finally:
            root.after(0, stop_spinner)

    threading.Thread(target=task, daemon=True).start()


def stop_spinner():
    progress_bar.stop()
    progress_bar.grid_remove()


def encrypt_action():
    infile = entry_file.get()
    if not infile:
        messagebox.showerror("Error", "Please select a file.")
        return
    outfile = infile + ".enc"
    password = entry_password.get()
    if not password:
        messagebox.showerror("Error", "Password cannot be empty.")
        return

    def do_encrypt():
        encrypt_file(infile, outfile, password)
        os.remove(infile)
        messagebox.showinfo("Success", f"Encrypted -> {outfile}\nOriginal file deleted.")
        upload_to_drive(outfile)  
    run_with_spinner(do_encrypt)


def decrypt_action():
    infile = entry_file.get()
    if not infile:
        messagebox.showerror("Error", "Please select a file.")
        return
    if not infile.endswith(".enc"):
        messagebox.showerror("Error", "Please select a .enc file to decrypt.")
        return
    password = entry_password.get()
    if not password:
        messagebox.showerror("Error", "Password cannot be empty.")
        return

    default_name = os.path.basename(infile).replace(".enc", "")
    out_path = filedialog.asksaveasfilename(
        title="Save Decrypted File As",
        initialfile=default_name,
        defaultextension="",
        filetypes=[("All Files", "*.*")]
    )
    if not out_path:
        return 
    def do_decrypt():
        decrypt_file(infile, out_path, password)
        try:
            os.remove(infile)  
            messagebox.showinfo("Success", f"Decrypted -> {out_path}\nEncrypted file deleted.")
        except Exception as e:
            messagebox.showwarning("Warning", f"Decrypted successfully, but failed to delete .enc file.\n{e}")

    run_with_spinner(do_decrypt)


root = tk.Tk()
root.title("AES File Encryption Tool with Cloud Upload")

tk.Label(root, text="Select File:").grid(row=0, column=0, padx=5, pady=5)
entry_file = tk.Entry(root, width=40)
entry_file.grid(row=0, column=1, padx=5, pady=5)
tk.Button(root, text="Browse", command=select_file).grid(row=0, column=2, padx=5, pady=5)

tk.Label(root, text="Password:").grid(row=1, column=0, padx=5, pady=5)
entry_password = tk.Entry(root, show="*", width=40)
entry_password.grid(row=1, column=1, padx=5, pady=5)

tk.Button(root, text="Encrypt", command=encrypt_action).grid(row=2, column=0, padx=5, pady=10)
tk.Button(root, text="Decrypt", command=decrypt_action).grid(row=2, column=1, padx=5, pady=10)

progress_bar = ttk.Progressbar(root, mode='indeterminate', length=300)
progress_bar.grid(row=3, column=0, columnspan=3, pady=10)
progress_bar.grid_remove()

root.mainloop()