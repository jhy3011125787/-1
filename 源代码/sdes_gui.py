import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import time
import threading
import random  # 添加random模块的导入
from sdes import SDES


class SDESGUI:
    """S-DES算法的GUI界面类"""

    def __init__(self, root):
        self.root = root
        self.root.title("S-DES加解密程序")
        self.root.geometry("800x600")
        self.root.resizable(True, True)

        self.sdes = SDES()
        self.brute_force_running = False

        # 创建标签页
        self.tab_control = ttk.Notebook(root)

        # 基本测试标签页
        self.tab_basic = ttk.Frame(self.tab_control)
        self.tab_control.add(self.tab_basic, text="基本测试")

        # ASCII加解密标签页
        self.tab_ascii = ttk.Frame(self.tab_control)
        self.tab_control.add(self.tab_ascii, text="ASCII加解密")

        # 暴力破解标签页
        self.tab_brute = ttk.Frame(self.tab_control)
        self.tab_control.add(self.tab_brute, text="暴力破解")

        # 密钥分析标签页
        self.tab_analysis = ttk.Frame(self.tab_control)
        self.tab_control.add(self.tab_analysis, text="密钥分析")

        self.tab_control.pack(expand=1, fill="both")

        # 初始化各个标签页
        self.init_basic_tab()
        self.init_ascii_tab()
        self.init_brute_tab()
        self.init_analysis_tab()

    def init_basic_tab(self):
        """初始化基本测试标签页"""
        # 创建输入框和按钮
        frame = ttk.Frame(self.tab_basic, padding="10")
        frame.pack(fill=tk.BOTH, expand=True)

        # 明文输入
        ttk.Label(frame, text="8位明文 (二进制):").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.plaintext_entry = ttk.Entry(frame, width=20)
        self.plaintext_entry.grid(row=0, column=1, sticky=tk.W, pady=5)
        self.plaintext_entry.insert(0, "00000000")

        # 密钥输入
        ttk.Label(frame, text="10位密钥 (二进制):").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.key_entry = ttk.Entry(frame, width=20)
        self.key_entry.grid(row=1, column=1, sticky=tk.W, pady=5)
        self.key_entry.insert(0, "0000000000")

        # 密文输入/输出
        ttk.Label(frame, text="8位密文 (二进制):").grid(row=2, column=0, sticky=tk.W, pady=5)
        self.ciphertext_entry = ttk.Entry(frame, width=20)
        self.ciphertext_entry.grid(row=2, column=1, sticky=tk.W, pady=5)
        self.ciphertext_entry.insert(0, "00000000")

        # 按钮区域
        button_frame = ttk.Frame(frame)
        button_frame.grid(row=3, column=0, columnspan=2, pady=10)

        ttk.Button(button_frame, text="加密", command=self.encrypt_basic).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="解密", command=self.decrypt_basic).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="生成随机明文", command=self.generate_random_plaintext).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="生成随机密钥", command=self.generate_random_key).pack(side=tk.LEFT, padx=5)

        # 结果显示
        ttk.Label(frame, text="结果:").grid(row=4, column=0, sticky=tk.NW, pady=5)
        self.result_text = scrolledtext.ScrolledText(frame, width=60, height=10)
        self.result_text.grid(row=4, column=1, pady=5)
        self.result_text.config(state=tk.DISABLED)

    def init_ascii_tab(self):
        """初始化ASCII加解密标签页"""
        frame = ttk.Frame(self.tab_ascii, padding="10")
        frame.pack(fill=tk.BOTH, expand=True)

        # 密钥输入
        ttk.Label(frame, text="10位密钥 (二进制):").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.ascii_key_entry = ttk.Entry(frame, width=20)
        self.ascii_key_entry.grid(row=0, column=1, sticky=tk.W, pady=5)
        self.ascii_key_entry.insert(0, "0000000000")

        # 明文输入
        ttk.Label(frame, text="明文 (ASCII):").grid(row=1, column=0, sticky=tk.NW, pady=5)
        self.ascii_plaintext_entry = scrolledtext.ScrolledText(frame, width=60, height=5)
        self.ascii_plaintext_entry.grid(row=1, column=1, pady=5)
        self.ascii_plaintext_entry.insert(tk.END, "Hello, S-DES!")

        # 密文输入/输出
        ttk.Label(frame, text="密文 (ASCII):").grid(row=2, column=0, sticky=tk.NW, pady=5)
        self.ascii_ciphertext_entry = scrolledtext.ScrolledText(frame, width=60, height=5)
        self.ascii_ciphertext_entry.grid(row=2, column=1, pady=5)

        # 按钮区域
        button_frame = ttk.Frame(frame)
        button_frame.grid(row=3, column=0, columnspan=2, pady=10)

        ttk.Button(button_frame, text="加密", command=self.encrypt_ascii).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="解密", command=self.decrypt_ascii).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="生成随机密钥", command=self.generate_random_ascii_key).pack(side=tk.LEFT, padx=5)

        # 结果显示
        ttk.Label(frame, text="结果:").grid(row=4, column=0, sticky=tk.NW, pady=5)
        self.ascii_result_text = scrolledtext.ScrolledText(frame, width=60, height=5)
        self.ascii_result_text.grid(row=4, column=1, pady=5)
        self.ascii_result_text.config(state=tk.DISABLED)

    def init_brute_tab(self):
        """初始化暴力破解标签页"""
        frame = ttk.Frame(self.tab_brute, padding="10")
        frame.pack(fill=tk.BOTH, expand=True)

        # 明文输入
        ttk.Label(frame, text="8位明文 (二进制):").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.brute_plaintext_entry = ttk.Entry(frame, width=20)
        self.brute_plaintext_entry.grid(row=0, column=1, sticky=tk.W, pady=5)
        self.brute_plaintext_entry.insert(0, "00000000")

        # 密文输入
        ttk.Label(frame, text="8位密文 (二进制):").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.brute_ciphertext_entry = ttk.Entry(frame, width=20)
        self.brute_ciphertext_entry.grid(row=1, column=1, sticky=tk.W, pady=5)
        self.brute_ciphertext_entry.insert(0, "00000000")

        # 进度条
        ttk.Label(frame, text="破解进度:").grid(row=2, column=0, sticky=tk.W, pady=5)
        self.brute_progress = ttk.Progressbar(frame, orient="horizontal", length=300, mode="determinate")
        self.brute_progress.grid(row=2, column=1, sticky=tk.W, pady=5)

        # 按钮区域
        button_frame = ttk.Frame(frame)
        button_frame.grid(row=3, column=0, columnspan=2, pady=10)

        self.brute_start_button = ttk.Button(button_frame, text="开始破解", command=self.start_brute_force)
        self.brute_start_button.pack(side=tk.LEFT, padx=5)
        self.brute_stop_button = ttk.Button(button_frame, text="停止破解", command=self.stop_brute_force,
                                            state=tk.DISABLED)
        self.brute_stop_button.pack(side=tk.LEFT, padx=5)

        # 结果显示
        ttk.Label(frame, text="破解结果 (可能的密钥):").grid(row=4, column=0, sticky=tk.NW, pady=5)
        self.brute_result_text = scrolledtext.ScrolledText(frame, width=60, height=10)
        self.brute_result_text.grid(row=4, column=1, pady=5)
        self.brute_result_text.config(state=tk.DISABLED)

        # 时间统计
        ttk.Label(frame, text="破解时间:").grid(row=5, column=0, sticky=tk.W, pady=5)
        self.brute_time_label = ttk.Label(frame, text="--:--:--")
        self.brute_time_label.grid(row=5, column=1, sticky=tk.W, pady=5)

    def init_analysis_tab(self):
        """初始化密钥分析标签页"""
        frame = ttk.Frame(self.tab_analysis, padding="10")
        frame.pack(fill=tk.BOTH, expand=True)

        # 按钮区域
        button_frame = ttk.Frame(frame)
        button_frame.pack(pady=10)

        ttk.Button(button_frame, text="分析密钥唯一性", command=self.analyze_key_uniqueness).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="分析密钥碰撞", command=self.analyze_key_collisions).pack(side=tk.LEFT, padx=5)

        # 结果显示
        ttk.Label(frame, text="分析结果:").pack(anchor=tk.W, pady=5)
        self.analysis_result_text = scrolledtext.ScrolledText(frame, width=80, height=20)
        self.analysis_result_text.pack(fill=tk.BOTH, expand=True, pady=5)
        self.analysis_result_text.config(state=tk.DISABLED)

    # 基本测试功能
    def encrypt_basic(self):
        try:
            plaintext = self.plaintext_entry.get().strip()
            key = self.key_entry.get().strip()

            # 验证输入
            if len(plaintext) != 8 or not all(c in '01' for c in plaintext):
                messagebox.showerror("输入错误", "明文必须是8位二进制数字")
                return

            if len(key) != 10 or not all(c in '01' for c in key):
                messagebox.showerror("输入错误", "密钥必须是10位二进制数字")
                return

            # 加密
            start_time = time.time()
            ciphertext = self.sdes.encrypt_bits(plaintext, key)
            end_time = time.time()

            # 显示结果
            self.ciphertext_entry.delete(0, tk.END)
            self.ciphertext_entry.insert(0, ciphertext)

            self.result_text.config(state=tk.NORMAL)
            self.result_text.delete(1.0, tk.END)
            self.result_text.insert(tk.END, f"明文: {plaintext}\n")
            self.result_text.insert(tk.END, f"密钥: {key}\n")
            self.result_text.insert(tk.END, f"加密后的密文: {ciphertext}\n")
            self.result_text.insert(tk.END, f"加密时间: {end_time - start_time:.6f}秒\n")
            self.result_text.config(state=tk.DISABLED)

        except Exception as e:
            messagebox.showerror("错误", str(e))

    def decrypt_basic(self):
        try:
            ciphertext = self.ciphertext_entry.get().strip()
            key = self.key_entry.get().strip()

            # 验证输入
            if len(ciphertext) != 8 or not all(c in '01' for c in ciphertext):
                messagebox.showerror("输入错误", "密文必须是8位二进制数字")
                return

            if len(key) != 10 or not all(c in '01' for c in key):
                messagebox.showerror("输入错误", "密钥必须是10位二进制数字")
                return

            # 解密
            start_time = time.time()
            plaintext = self.sdes.decrypt_bits(ciphertext, key)
            end_time = time.time()

            # 显示结果
            self.plaintext_entry.delete(0, tk.END)
            self.plaintext_entry.insert(0, plaintext)

            self.result_text.config(state=tk.NORMAL)
            self.result_text.delete(1.0, tk.END)
            self.result_text.insert(tk.END, f"密文: {ciphertext}\n")
            self.result_text.insert(tk.END, f"密钥: {key}\n")
            self.result_text.insert(tk.END, f"解密后的明文: {plaintext}\n")
            self.result_text.insert(tk.END, f"解密时间: {end_time - start_time:.6f}秒\n")
            self.result_text.config(state=tk.DISABLED)

        except Exception as e:
            messagebox.showerror("错误", str(e))

    # ASCII加解密功能
    def encrypt_ascii(self):
        try:
            plaintext = self.ascii_plaintext_entry.get(1.0, tk.END).strip()
            key = self.ascii_key_entry.get().strip()

            # 验证密钥
            if len(key) != 10 or not all(c in '01' for c in key):
                messagebox.showerror("输入错误", "密钥必须是10位二进制数字")
                return

            # 加密
            start_time = time.time()
            ciphertext = self.sdes.encrypt_ascii(plaintext, key)
            end_time = time.time()

            # 显示结果
            self.ascii_ciphertext_entry.delete(1.0, tk.END)
            self.ascii_ciphertext_entry.insert(tk.END, ciphertext)

            self.ascii_result_text.config(state=tk.NORMAL)
            self.ascii_result_text.delete(1.0, tk.END)
            self.ascii_result_text.insert(tk.END, f"加密完成，共加密 {len(plaintext)} 个字符\n")
            self.ascii_result_text.insert(tk.END, f"加密时间: {end_time - start_time:.6f}秒\n")
            self.ascii_result_text.config(state=tk.DISABLED)

        except Exception as e:
            messagebox.showerror("错误", str(e))

    def decrypt_ascii(self):
        try:
            ciphertext = self.ascii_ciphertext_entry.get(1.0, tk.END).strip()
            key = self.ascii_key_entry.get().strip()

            # 验证密钥
            if len(key) != 10 or not all(c in '01' for c in key):
                messagebox.showerror("输入错误", "密钥必须是10位二进制数字")
                return

            # 解密
            start_time = time.time()
            plaintext = self.sdes.decrypt_ascii(ciphertext, key)
            end_time = time.time()

            # 显示结果
            self.ascii_plaintext_entry.delete(1.0, tk.END)
            self.ascii_plaintext_entry.insert(tk.END, plaintext)

            self.ascii_result_text.config(state=tk.NORMAL)
            self.ascii_result_text.delete(1.0, tk.END)
            self.ascii_result_text.insert(tk.END, f"解密完成，共解密 {len(ciphertext)} 个字符\n")
            self.ascii_result_text.insert(tk.END, f"解密时间: {end_time - start_time:.6f}秒\n")
            self.ascii_result_text.config(state=tk.DISABLED)

        except Exception as e:
            messagebox.showerror("错误", str(e))

    # 暴力破解功能
    def update_brute_progress(self, progress):
        """更新破解进度条"""
        self.brute_progress["value"] = progress
        self.root.update_idletasks()

    def brute_force_thread(self, plaintext, ciphertext):
        """暴力破解线程函数"""
        start_time = time.time()

        # 执行暴力破解
        possible_keys = self.sdes.brute_force(plaintext, ciphertext, self.update_brute_progress)

        end_time = time.time()
        elapsed_time = end_time - start_time

        # 格式化时间
        hours, remainder = divmod(int(elapsed_time), 3600)
        minutes, seconds = divmod(remainder, 60)
        time_str = f"{hours:02d}:{minutes:02d}:{seconds:02d}"

        # 更新UI
        self.brute_time_label.config(text=time_str)

        self.brute_result_text.config(state=tk.NORMAL)
        self.brute_result_text.delete(1.0, tk.END)

        if possible_keys:
            self.brute_result_text.insert(tk.END, f"找到 {len(possible_keys)} 个可能的密钥:\n\n")
            for i, key in enumerate(possible_keys, 1):
                self.brute_result_text.insert(tk.END, f"密钥 {i}: {key}\n")
        else:
            self.brute_result_text.insert(tk.END, "未找到匹配的密钥")

        self.brute_result_text.config(state=tk.DISABLED)

        # 恢复按钮状态
        self.brute_start_button.config(state=tk.NORMAL)
        self.brute_stop_button.config(state=tk.DISABLED)
        self.brute_force_running = False

    def start_brute_force(self):
        try:
            plaintext = self.brute_plaintext_entry.get().strip()
            ciphertext = self.brute_ciphertext_entry.get().strip()

            # 验证输入
            if len(plaintext) != 8 or not all(c in '01' for c in plaintext):
                messagebox.showerror("输入错误", "明文必须是8位二进制数字")
                return

            if len(ciphertext) != 8 or not all(c in '01' for c in ciphertext):
                messagebox.showerror("输入错误", "密文必须是8位二进制数字")
                return

            # 重置进度条和结果
            self.brute_progress["value"] = 0
            self.brute_result_text.config(state=tk.NORMAL)
            self.brute_result_text.delete(1.0, tk.END)
            self.brute_result_text.insert(tk.END, "正在破解中...\n")
            self.brute_result_text.config(state=tk.DISABLED)
            self.brute_time_label.config(text="00:00:00")

            # 禁用开始按钮，启用停止按钮
            self.brute_start_button.config(state=tk.DISABLED)
            self.brute_stop_button.config(state=tk.NORMAL)
            self.brute_force_running = True

            # 在新线程中执行暴力破解
            thread = threading.Thread(target=self.brute_force_thread, args=(plaintext, ciphertext))
            thread.daemon = True  # 守护线程，程序退出时自动结束
            thread.start()

        except Exception as e:
            messagebox.showerror("错误", str(e))
            self.brute_start_button.config(state=tk.NORMAL)
            self.brute_stop_button.config(state=tk.DISABLED)

    def stop_brute_force(self):
        # 这里只是简单地更改状态，实际实现中可能需要更复杂的线程中断机制
        self.brute_force_running = False
        self.brute_start_button.config(state=tk.NORMAL)
        self.brute_stop_button.config(state=tk.DISABLED)

        self.brute_result_text.config(state=tk.NORMAL)
        self.brute_result_text.insert(tk.END, "\n破解已停止")
        self.brute_result_text.config(state=tk.DISABLED)

    # 密钥分析功能
    def analyze_key_uniqueness(self):
        """分析密钥唯一性：随机选择明密文对，检查是否有多个密钥"""
        self.analysis_result_text.config(state=tk.NORMAL)
        self.analysis_result_text.delete(1.0, tk.END)
        self.analysis_result_text.insert(tk.END, "正在分析密钥唯一性...\n\n")
        self.root.update_idletasks()

        try:
            # 随机生成明文和密钥
            plaintext = ''.join(str(random.randint(0, 1)) for _ in range(8))
            key = ''.join(str(random.randint(0, 1)) for _ in range(10))

            # 加密得到密文
            ciphertext = self.sdes.encrypt_bits(plaintext, key)

            self.analysis_result_text.insert(tk.END, f"随机明文: {plaintext}\n")
            self.analysis_result_text.insert(tk.END, f"随机密钥: {key}\n")
            self.analysis_result_text.insert(tk.END, f"加密得到的密文: {ciphertext}\n\n")

            # 查找所有可能的密钥
            start_time = time.time()
            possible_keys = self.sdes.brute_force(plaintext, ciphertext)
            end_time = time.time()

            self.analysis_result_text.insert(tk.END, f"找到 {len(possible_keys)} 个可能的密钥:\n")
            for i, k in enumerate(possible_keys, 1):
                self.analysis_result_text.insert(tk.END, f"  密钥 {i}: {k}\n")

            self.analysis_result_text.insert(tk.END, f"\n分析时间: {end_time - start_time:.6f}秒\n\n")

            if len(possible_keys) > 1:
                self.analysis_result_text.insert(tk.END,
                                                 "结论: 存在多个密钥可以将相同的明文加密为相同的密文，S-DES算法存在密钥碰撞现象。")
            else:
                self.analysis_result_text.insert(tk.END, "结论: 对于该明密文对，只存在一个有效密钥。")

        except Exception as e:
            self.analysis_result_text.insert(tk.END, f"分析出错: {str(e)}")

        self.analysis_result_text.config(state=tk.DISABLED)

    def analyze_key_collisions(self):
        """分析密钥碰撞：检查是否存在不同密钥加密同一明文得到相同密文"""
        self.analysis_result_text.config(state=tk.NORMAL)
        self.analysis_result_text.delete(1.0, tk.END)
        self.analysis_result_text.insert(tk.END, "正在分析密钥碰撞...\n\n")
        self.root.update_idletasks()

        try:
            # 随机生成一个明文
            plaintext = ''.join(str(random.randint(0, 1)) for _ in range(8))
            self.analysis_result_text.insert(tk.END, f"随机明文: {plaintext}\n\n")

            # 创建一个字典，记录密文对应的密钥
            cipher_key_map = {}
            collision_found = False

            # 遍历所有可能的密钥
            total_keys = 1024
            for i in range(total_keys):
                # 生成10位密钥
                key = format(i, '010b')

                # 加密
                ciphertext = self.sdes.encrypt_bits(plaintext, key)

                # 检查是否已有该密文的记录
                if ciphertext in cipher_key_map:
                    # 找到碰撞
                    collision_found = True
                    self.analysis_result_text.insert(tk.END, f"发现密钥碰撞!\n")
                    self.analysis_result_text.insert(tk.END, f"密文: {ciphertext}\n")
                    self.analysis_result_text.insert(tk.END, f"密钥1: {cipher_key_map[ciphertext]}\n")
                    self.analysis_result_text.insert(tk.END, f"密钥2: {key}\n\n")
                    break

                # 记录密文和密钥的对应关系
                cipher_key_map[ciphertext] = key

                # 更新进度
                if i % 100 == 0:
                    self.analysis_result_text.insert(tk.END, f"已检查 {i}/{total_keys} 个密钥...\n")
                    self.analysis_result_text.see(tk.END)
                    self.root.update_idletasks()

            if not collision_found:
                self.analysis_result_text.insert(tk.END, f"已检查所有 {total_keys} 个密钥，未发现碰撞。\n")
            else:
                self.analysis_result_text.insert(tk.END, "结论: S-DES算法存在不同密钥加密同一明文得到相同密文的情况。")

        except Exception as e:
            self.analysis_result_text.insert(tk.END, f"分析出错: {str(e)}")

        self.analysis_result_text.config(state=tk.DISABLED)

    # 辅助功能
    def generate_random_plaintext(self):
        """生成随机8位明文"""
        plaintext = ''.join(str(random.randint(0, 1)) for _ in range(8))
        self.plaintext_entry.delete(0, tk.END)
        self.plaintext_entry.insert(0, plaintext)

    def generate_random_key(self):
        """生成随机10位密钥"""
        key = ''.join(str(random.randint(0, 1)) for _ in range(10))
        self.key_entry.delete(0, tk.END)
        self.key_entry.insert(0, key)

    def generate_random_ascii_key(self):
        """为ASCII加解密生成随机10位密钥"""
        key = ''.join(str(random.randint(0, 1)) for _ in range(10))
        self.ascii_key_entry.delete(0, tk.END)
        self.ascii_key_entry.insert(0, key)


if __name__ == "__main__":
    root = tk.Tk()
    app = SDESGUI(root)
    root.mainloop()
