"""
WEB APPLICATION ACCESS CONTROL TESTER
A GUI tool for testing web application security by scanning URLs and paths for vulnerabilities.
Features include:
- User authentication (login/registration)
- Multi-threaded website scanning
- Scheduled scans
- Results logging and export
"""

# -------------------------------
# IMPORTS
# -------------------------------
import tkinter as tk  # Main GUI library
from tkinter import ttk, messagebox, scrolledtext, filedialog  # GUI components
import re  # Regular expressions for input validation
from threading import Thread, Semaphore  # Thread management for concurrent scanning
import requests  # HTTP requests for website scanning
from urllib.parse import urljoin, urlparse  # URL manipulation
from datetime import datetime  # Timestamps for scan logs
import pytz  # Timezone handling
import time  # Time-related functions
from PIL import Image, ImageTk  # Image handling for GUI
from concurrent.futures import ThreadPoolExecutor, as_completed  # Advanced thread pooling

# -------------------------------
# CONFIGURATION CONSTANTS
# -------------------------------
LOGIN_BG = "/Users/amritkumarsah/Downloads/3rd year /second semster/fyp/tool/access control.py/login_bg.jpg"  # Background image path
BG_COLOR = "#2c3e50"  # Main background color
BUTTON_COLOR = "#3498db"  # Primary button color
TEXT_COLOR = "#ffffff"  # Text color
FONT = ("Arial", 12)  # Standard font
TITLE_FONT = ("Arial", 24, "bold")  # Title font
MAX_THREADS = 20  # Maximum concurrent scanning threads
SCAN_TIMEOUT = 10  # Timeout for HTTP requests (seconds)

# -------------------------------
# VALIDATION FUNCTIONS
# -------------------------------
def is_valid_email(email):
    """Validate email format using regex"""
    return re.match(r'^[\w\.-]+@[\w\.-]+\.\w+$', email)

def is_valid_password(password):
    """Check if password meets minimum length requirement"""
    return len(password) >= 8

def is_valid_url(url):
    """Validate URL format and scheme"""
    try:
        result = urlparse(url)
        return all([result.scheme in ('http', 'https'), result.netloc])
    except ValueError:
        return False

# -------------------------------
# WEBSITE SCANNING LOGIC
# -------------------------------
def scan_website(urls, paths, results_text):
    """
    Main scanning function that tests URLs with given paths
    Uses thread pooling for concurrent requests
    """
    thread_semaphore = Semaphore(MAX_THREADS)  # Limit concurrent threads
    
    def fetch_url(url, path):
        """Worker function for individual URL testing"""
        with thread_semaphore:  # Thread limiting
            try:
                if not is_valid_url(url):
                    results_text.after(0, lambda: results_text.insert(
                        tk.END, f"[INVALID URL] {url}\n"))
                    return
                
                full_url = urljoin(url, path.strip())  # Combine base URL with path
                start_time = time.time()  # For timing the request
                
                try:
                    # Make HTTP request with timeout
                    response = requests.get(full_url, timeout=SCAN_TIMEOUT)
                    status_code = response.status_code
                    # Map status codes to human-readable format
                    status = {
                        200: "OK",
                        403: "FORBIDDEN",
                        404: "NOT FOUND"
                    }.get(status_code, "UNKNOWN")
                    elapsed = round((time.time() - start_time) * 1000, 2)  # Calculate response time
                    # Update results in GUI thread-safe
                    results_text.after(0, lambda: results_text.insert(
                        tk.END, f"[{status}] {full_url} (Status: {status_code}) [Time: {elapsed}ms]\n"))
                except requests.exceptions.RequestException as e:
                    elapsed = round((time.time() - start_time) * 1000, 2)
                    results_text.after(0, lambda: results_text.insert(
                        tk.END, f"[ERROR] {full_url} - {str(e)} [Time: {elapsed}ms]\n"))
            except Exception as e:
                results_text.after(0, lambda: results_text.insert(
                    tk.END, f"[SYSTEM ERROR] {url}{path} - {str(e)}\n"))

    # Use ThreadPoolExecutor for efficient thread management
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        futures = []
        for url in urls:
            url = url.strip()
            if not url:
                continue
                
            for path in paths:
                path = path.strip()
                if not path:
                    continue
                    
                futures.append(executor.submit(fetch_url, url, path))
        
        # Wait for all tasks to complete
        for future in as_completed(futures):
            try:
                future.result()  # Get results (or raise exceptions)
            except Exception as e:
                results_text.after(0, lambda: results_text.insert(
                    tk.END, f"[THREAD ERROR] {str(e)}\n"))

# -------------------------------
# USER AUTHENTICATION FUNCTIONS
# -------------------------------
def register():
    """Handle user registration with validation"""
    username = entry_username_signup.get()
    password = entry_password_signup.get()

    if not username or not password:
        messagebox.showwarning("Validation Error", "Username and Password cannot be empty!")
        return

    if not is_valid_email(username):
        messagebox.showwarning("Validation Error", "Please enter a valid email address!")
        return

    if not is_valid_password(password):
        messagebox.showwarning("Validation Error", "Password must be at least 8 characters!")
        return

    if username in user_data:
        messagebox.showerror("Error", "User already exists!")
    else:
        user_data[username] = password  # Store user in memory
        messagebox.showinfo("Success", "User registered successfully!")
        entry_username_signup.delete(0, tk.END)
        entry_password_signup.delete(0, tk.END)

def login():
    """Handle user login with validation"""
    username = entry_username_login.get()
    password = entry_password_login.get()

    if not username or not password:
        messagebox.showwarning("Validation Error", "Username and Password cannot be empty!")
        return

    if user_data.get(username) == password:
        messagebox.showinfo("Success", f"Welcome {username}!")
        entry_username_login.delete(0, tk.END)
        entry_password_login.delete(0, tk.END)
        open_access_control_page()  # Proceed to main application
    else:
        messagebox.showerror("Error", "Invalid username or password!")

# -------------------------------
# PASSWORD VISIBILITY TOGGLE
# -------------------------------
def toggle_password_visibility(entry, var):
    """Toggle password field between visible and hidden"""
    entry.config(show="" if var.get() else "*")

# -------------------------------
# GUI FRAME SWITCHING
# -------------------------------
def show_login_frame():
    """Switch to login view"""
    signup_frame.pack_forget()
    login_frame.pack(pady=20)

def show_signup_frame():
    """Switch to registration view"""
    login_frame.pack_forget()
    signup_frame.pack(pady=20)

# -------------------------------
# ACCESS CONTROL SCANNER PAGE
# -------------------------------
def open_access_control_page():
    """Main application window after login"""
    root.withdraw()  # Hide login window

    access_window = tk.Toplevel(root)
    access_window.title("Web-App Access Control Tester")
    access_window.state('zoomed')  # Start maximized
    access_window.configure(bg=BG_COLOR)
    
    # Configure responsive grid layout
    access_window.grid_rowconfigure(0, weight=1)
    access_window.grid_columnconfigure(0, weight=1)

    # Main container frame
    main_container = tk.Frame(access_window, bg=BG_COLOR)
    main_container.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
    main_container.grid_rowconfigure(0, weight=1)
    main_container.grid_columnconfigure(0, weight=1)

    # Title frame
    title_frame = tk.Frame(main_container, bg=BG_COLOR)
    title_frame.grid(row=0, column=0, sticky="ew", pady=(0, 30))
    
    tk.Label(title_frame, 
             text="Web-App Access Control Tester",
             font=TITLE_FONT, 
             bg=BG_COLOR, 
             fg=TEXT_COLOR).pack()

    # Create notebook (tabbed interface)
    notebook = ttk.Notebook(main_container)
    notebook.grid(row=1, column=0, sticky="nsew", pady=10)
    
    # Scan Configuration Tab
    config_frame = tk.Frame(notebook, bg=BG_COLOR)
    notebook.add(config_frame, text="Scan Configuration")
    
    # URL Section
    url_frame = tk.LabelFrame(config_frame, text="Target URLs", bg=BG_COLOR, fg=TEXT_COLOR, padx=15, pady=15)
    url_frame.pack(fill=tk.X, pady=15)
    
    tk.Label(url_frame, text="Enter website URL(s) (comma separated):", bg=BG_COLOR, fg=TEXT_COLOR).pack(anchor="w", pady=6)
    url_entry = tk.Entry(url_frame, bg="#34495e", fg=TEXT_COLOR, insertbackground=TEXT_COLOR)
    url_entry.pack(fill=tk.X, pady=5)

    def paste_url():
        """Paste from clipboard to URL field"""
        try:
            url_entry.delete(0, tk.END)
            url_entry.insert(0, root.clipboard_get())
        except tk.TclError:
            pass

    tk.Button(url_frame, text="Paste URL", bg=BUTTON_COLOR, command=paste_url).pack(pady=10)

    # Paths Section
    paths_frame = tk.LabelFrame(config_frame, text="Paths to Test", bg=BG_COLOR, fg=TEXT_COLOR, padx=15, pady=15)
    paths_frame.pack(fill=tk.BOTH, expand=True, pady=15)
    
    tk.Label(paths_frame, text="Enter paths to test (one per line):", bg=BG_COLOR, fg=TEXT_COLOR).pack(anchor="w", pady=9)
    paths_text = scrolledtext.ScrolledText(paths_frame, height=12, bg="#34495e", fg=TEXT_COLOR, insertbackground=TEXT_COLOR)
    paths_text.insert(tk.END, "/admin\n/login\n/private\n/config")  # Default test paths
    paths_text.pack(fill=tk.BOTH, expand=True)

    # Scan Results Tab
    results_frame = tk.Frame(notebook, bg=BG_COLOR)
    notebook.add(results_frame, text="Scan Results")
    
    results_text = scrolledtext.ScrolledText(results_frame, height=25, bg="#34495e", fg=TEXT_COLOR, insertbackground=TEXT_COLOR)
    results_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

    # Button Panel
    button_panel = tk.Frame(main_container, bg=BG_COLOR)
    button_panel.grid(row=2, column=0, sticky="ew", pady=20)
    
    # Configure button grid columns
    for i in range(6):
        button_panel.grid_columnconfigure(i, weight=1)

    scheduled_time = {"time": None}  # Store scheduled scan time
    scan_active = False  # Track scan state

    def start_scan():
        """Initiate website scanning process"""
        nonlocal scan_active
        if scan_active:
            messagebox.showwarning("Scan Running", "A scan is already in progress!")
            return
            
        urls = [url.strip() for url in url_entry.get().split(',') if url.strip()]
        paths = [path.strip() for path in paths_text.get(1.0, tk.END).split("\n") if path.strip()]

        if not urls:
            messagebox.showerror("Input Error", "Please enter at least one valid URL.")
            return
        if not paths:
            messagebox.showerror("Input Error", "Please enter at least one path.")
            return

        # Validate URLs before scanning
        invalid_urls = [url for url in urls if not is_valid_url(url)]
        if invalid_urls:
            results_text.insert(tk.END, "\nInvalid URLs detected:\n")
            for url in invalid_urls:
                results_text.insert(tk.END, f"- {url}\n")
            results_text.insert(tk.END, "Please correct these URLs and try again.\n")
            return

        scan_active = True
        results_text.insert(tk.END, f"\nScan started at {datetime.now(pytz.timezone('Asia/Kathmandu')).strftime('%Y-%m-%d %H:%M:%S')} NPT\n")
        
        def scan_complete_callback():
            """Callback when scan completes"""
            nonlocal scan_active
            scan_active = False
            results_text.insert(tk.END, "\nScan completed!\n")
        
        # Start scan in separate thread
        Thread(target=lambda: [scan_website(urls, paths, results_text), 
                             results_text.after(0, scan_complete_callback)]).start()
        notebook.select(1)  # Switch to results tab

    def schedule_scan():
        """Setup scheduled scans"""
        if scan_active:
            messagebox.showwarning("Scan Running", "Cannot schedule while scan is in progress!")
            return
            
        schedule_window = tk.Toplevel(access_window)
        schedule_window.title("Schedule Scan")
        schedule_window.geometry("350x160")
        schedule_window.configure(bg=BG_COLOR)

        tk.Label(schedule_window, text="Enter Time (HH:MM NPT):", bg=BG_COLOR).pack(pady=10)
        entry_time = tk.Entry(schedule_window, bg="#34495e", fg=TEXT_COLOR, insertbackground=TEXT_COLOR)
        entry_time.pack(pady=5)

        def confirm_schedule():
            """Validate and set scheduled time"""
            scan_time = entry_time.get().strip()
            if validate_time_format(scan_time):
                scheduled_time["time"] = scan_time
                results_text.insert(tk.END, f"\nScheduled daily scan at {scan_time} NPT\n")
                schedule_window.destroy()
            else:
                messagebox.showwarning("Invalid Input", "Please use HH:MM format (24-hour)")

        tk.Button(schedule_window, text="Confirm", bg=BUTTON_COLOR, command=confirm_schedule).pack(pady=10)

    def validate_time_format(time_str):
        """Check time format validity"""
        try:
            datetime.strptime(time_str, "%H:%M")
            return True
        except ValueError:
            return False

    def clear_results():
        """Clear scan results"""
        if scan_active:
            messagebox.showwarning("Scan Running", "Cannot clear results during active scan!")
            return
        results_text.delete(1.0, tk.END)

    def save_results():
        """Save scan results to file"""
        if scan_active:
            messagebox.showwarning("Scan Running", "Cannot save during active scan!")
            return
            
        data = results_text.get(1.0, tk.END)
        if not data.strip():
            messagebox.showwarning("No Results", "No results to save.")
            return
            
        file_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text Files", "*.txt"), ("CSV Files", "*.csv")],
            initialfile=f"scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        )
        if file_path:
            try:
                with open(file_path, "w") as file:
                    file.write(data)
                messagebox.showinfo("Success", f"Results saved to:\n{file_path}")
            except Exception as e:
                messagebox.showerror("Save Error", f"Failed to save file:\n{str(e)}")

    def upload_checklist():
        """Upload custom paths checklist"""
        if scan_active:
            messagebox.showwarning("Scan Running", "Cannot upload during active scan!")
            return
            
        file_path = filedialog.askopenfilename(filetypes=[("Text Files", "*.txt"), ("CSV Files", "*.csv")])
        if file_path:
            try:
                with open(file_path, 'r') as file:
                    paths_text.delete(1.0, tk.END)
                    paths_text.insert(tk.END, file.read())
                messagebox.showinfo("Success", "Checklist uploaded successfully!")
            except Exception as e:
                messagebox.showerror("Upload Error", f"Failed to read file:\n{str(e)}")

    def logout():
        """Return to login screen"""
        if scan_active:
            messagebox.showwarning("Scan Running", "Please wait for scan to complete!")
            return
        access_window.destroy()
        root.deiconify()  # Show login window again

    # Create action buttons
    buttons = [
        ("Start Scan", start_scan),
        ("Schedule Scan", schedule_scan),
        ("Clear Results", clear_results),
        ("Save Results", save_results),
        ("Upload Checklist", upload_checklist),
        ("Logout", logout)
    ]
    
    for col, (text, cmd) in enumerate(buttons):
        btn = tk.Button(button_panel, text=text, bg=BUTTON_COLOR, command=cmd)
        btn.grid(row=0, column=col, padx=5, sticky="ew")
        # Button hover effects
        btn.bind("<Enter>", lambda e: e.widget.config(bg="#2980b9"))
        btn.bind("<Leave>", lambda e: e.widget.config(bg=BUTTON_COLOR))

    # Footer
    tk.Label(main_container, 
             text="@2025 Web-App Access Control Tester | v1.1",
             font=("Arial", 11), 
             bg=BG_COLOR, 
             fg=TEXT_COLOR).grid(row=3, column=0, pady=10)

    def scheduler_loop():
        """Background thread for scheduled scans"""
        while True:
            if scheduled_time["time"]:
                np_time = datetime.now(pytz.timezone("Asia/Kathmandu")).strftime("%H:%M")
                if np_time == scheduled_time["time"] and not scan_active:
                    start_scan()
                    time.sleep(60)  # Prevent multiple triggers
            time.sleep(5)

    # Start scheduler in background
    Thread(target=scheduler_loop, daemon=True).start()

# -------------------------------
# MAIN APPLICATION SETUP
# -------------------------------
root = tk.Tk()
root.title("Access Control Tester")

try:
    # Load and set background image
    bg_image = Image.open(LOGIN_BG)
    bg_photo = ImageTk.PhotoImage(bg_image.resize((root.winfo_screenwidth(), root.winfo_screenheight())))
    bg_label = tk.Label(root, image=bg_photo)
    bg_label.place(x=0, y=0, relwidth=1, relheight=1)
    bg_label.image = bg_photo
except Exception as e:
    print(f"Error loading background: {e}")
    root.configure(bg=BG_COLOR)  # Fallback to solid color

# Main form container
form_container = tk.Frame(root, bg="#34495e", bd=0, highlightthickness=0)
form_container.place(relx=0.5, rely=0.5, anchor="center")

title_label = tk.Label(form_container, 
                      text="ACCESS CONTROL TESTER",
                      font=TITLE_FONT,
                      bg="white",
                      fg=BG_COLOR)
title_label.pack(pady=(0, 20))

user_data = {}  # In-memory user storage (for demo purposes)

# -------------------------------
# LOGIN FRAME COMPONENTS
# -------------------------------
login_frame = tk.Frame(form_container, bg="#416991")
tk.Label(login_frame, text="Email:", bg=BUTTON_COLOR, font=FONT).pack(pady=5)
entry_username_login = tk.Entry(login_frame, width=30, font=FONT, bg="#34495e", relief=tk.FLAT)
entry_username_login.pack(pady=5)
tk.Label(login_frame, text="Password:", bg=BUTTON_COLOR).pack(pady=5)
entry_password_login = tk.Entry(login_frame, show="*", width=30, font=FONT, bg="#34495e", relief=tk.FLAT)
entry_password_login.pack(pady=5)

show_pass_login_var = tk.BooleanVar()
show_pass_login = tk.Checkbutton(login_frame, text="Show Password", variable=show_pass_login_var,
                                bg="#416991", fg=TEXT_COLOR, selectcolor="#34495e",
                                command=lambda: toggle_password_visibility(entry_password_login, show_pass_login_var))
show_pass_login.pack(pady=5)

tk.Button(login_frame, text="Login", bg=BUTTON_COLOR, font=FONT, 
          command=login).pack(pady=15)
tk.Button(login_frame, text="Sign Up", bg="#34495e", font=FONT, 
          relief=tk.FLAT, command=show_signup_frame).pack(pady=5)

# -------------------------------
# SIGNUP FRAME COMPONENTS
# -------------------------------
signup_frame = tk.Frame(form_container, bg="#416991")
tk.Label(signup_frame, text="Email:", bg="#34495e").pack(pady=5)
entry_username_signup = tk.Entry(signup_frame, width=30, font=FONT, bg="#34495e", relief=tk.FLAT)
entry_username_signup.pack(pady=5)
tk.Label(signup_frame, text="Password:", bg="#34495e").pack(pady=5)
entry_password_signup = tk.Entry(signup_frame, show="*", width=30, font=FONT, bg="#34495e", relief=tk.FLAT)
entry_password_signup.pack(pady=5)

show_pass_signup_var = tk.BooleanVar()
show_pass_signup = tk.Checkbutton(signup_frame, text="Show Password", variable=show_pass_signup_var,
                                 bg="#416991", fg=TEXT_COLOR, selectcolor="#34495e",
                                 command=lambda: toggle_password_visibility(entry_password_signup, show_pass_signup_var))
show_pass_signup.pack(pady=5)

tk.Button(signup_frame, text="Register", bg=BUTTON_COLOR, font=FONT, 
          relief=tk.FLAT, command=register).pack(pady=15)
tk.Button(signup_frame, text="Back to Login", bg="#34495e", font=FONT, 
          relief=tk.FLAT, command=show_login_frame).pack(pady=5)

# -------------------------------
# FOOTER COMPONENTS
# -------------------------------
tk.Label(root, 
         text="@2025 Web-App Access Control Tester | v1.1",
         font=("Arial", 15), 
         bg="black", 
         fg="white").pack(side="bottom", pady=20)

tk.Label(root, 
         text="Web-App Access Control Testing Tool",
         font=("Arial", 20, "bold"), 
         bg="black", 
         fg="white").pack(side="top", pady=30)

# Start with login frame visible
show_login_frame()
root.mainloop()