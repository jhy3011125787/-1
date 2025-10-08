class SDES:
    """S-DES算法实现类"""

    # 置换表定义
    P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
    P8 = [6, 3, 7, 4, 8, 5, 10, 9]
    LEFT_SHIFT_1 = [2, 3, 4, 5, 1]  # 左移1位
    LEFT_SHIFT_2 = [3, 4, 5, 1, 2]  # 左移2位
    IP = [2, 6, 3, 1, 4, 8, 5, 7]
    IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
    EP_BOX = [4, 1, 2, 3, 2, 3, 4, 1]
    S1_BOX = [
        [1, 0, 3, 2],
        [3, 2, 1, 0],
        [0, 2, 1, 3],
        [3, 1, 0, 2]
    ]
    S2_BOX = [
        [0, 1, 2, 3],
        [2, 3, 1, 0],
        [3, 0, 1, 2],
        [2, 1, 0, 3]
    ]
    SP_BOX = [2, 4, 3, 1]

    def __init__(self):
        pass

    def permute(self, bits, permutation):
        """
        按照置换表对二进制位进行置换
        bits: 二进制字符串
        permutation: 置换表，元素为位置索引（1-based）
        返回: 置换后的二进制字符串
        """
        return ''.join([bits[i - 1] for i in permutation])

    def left_shift(self, bits, shift_table):
        """
        按照移位表进行左移
        bits: 5位二进制字符串
        shift_table: 移位表，例如LEFT_SHIFT_1或LEFT_SHIFT_2
        返回: 移位后的5位二进制字符串
        """
        return ''.join([bits[i - 1] for i in shift_table])

    def generate_subkeys(self, key):
        """
        生成两个子密钥k1和k2
        key: 10位二进制字符串
        返回: (k1, k2)，每个都是8位二进制字符串
        """
        # 应用P10置换
        p10_key = self.permute(key, self.P10)

        # 分为左右两部分，各5位
        left = p10_key[:5]
        right = p10_key[5:]

        # 生成k1
        left_shift1 = self.left_shift(left, self.LEFT_SHIFT_1)
        right_shift1 = self.left_shift(right, self.LEFT_SHIFT_1)
        combined1 = left_shift1 + right_shift1
        k1 = self.permute(combined1, self.P8)

        # 生成k2
        left_shift2 = self.left_shift(left_shift1, self.LEFT_SHIFT_2)
        right_shift2 = self.left_shift(right_shift1, self.LEFT_SHIFT_2)
        combined2 = left_shift2 + right_shift2
        k2 = self.permute(combined2, self.P8)

        return k1, k2

    def f_function(self, right, subkey):
        """
        轮函数f
        right: 4位二进制字符串
        subkey: 8位二进制字符串
        返回: 4位二进制字符串
        """
        # 扩展置换为8位
        expanded = self.permute(right, self.EP_BOX)

        # 与子密钥异或
        xor_result = self.xor_bits(expanded, subkey)

        # 分为两部分，进入S盒
        left_s = xor_result[:4]
        right_s = xor_result[4:]

        # S1盒置换
        row1 = int(left_s[0] + left_s[3], 2)
        col1 = int(left_s[1] + left_s[2], 2)
        s1_out = format(self.S1_BOX[row1][col1], '02b')

        # S2盒置换
        row2 = int(right_s[0] + right_s[3], 2)
        col2 = int(right_s[1] + right_s[2], 2)
        s2_out = format(self.S2_BOX[row2][col2], '02b')

        # 合并S盒输出
        s_out = s1_out + s2_out

        # SP盒置换
        return self.permute(s_out, self.SP_BOX)

    def xor_bits(self, a, b):
        """
        对两个二进制字符串进行异或操作
        a, b: 长度相同的二进制字符串
        返回: 异或结果的二进制字符串
        """
        return ''.join(str(int(x) ^ int(y)) for x, y in zip(a, b))

    def encrypt_bits(self, plaintext, key):
        """
        加密8位二进制明文
        plaintext: 8位二进制字符串
        key: 10位二进制字符串
        返回: 8位二进制密文
        """
        # 生成子密钥
        k1, k2 = self.generate_subkeys(key)

        # 初始置换
        ip_result = self.permute(plaintext, self.IP)

        # 分为左右两部分
        left = ip_result[:4]
        right = ip_result[4:]

        # 第一轮Feistel网络
        f_output = self.f_function(right, k1)
        new_left = self.xor_bits(left, f_output)
        new_right = right

        # 交换
        left2 = new_right
        right2 = new_left

        # 第二轮Feistel网络
        f_output2 = self.f_function(right2, k2)
        new_left2 = self.xor_bits(left2, f_output2)
        new_right2 = right2

        # 合并
        pre_output = new_left2 + new_right2

        # 最终置换
        ciphertext = self.permute(pre_output, self.IP_INV)

        return ciphertext

    def decrypt_bits(self, ciphertext, key):
        """
        解密密文
        ciphertext: 8位二进制字符串
        key: 10位二进制字符串
        返回: 8位二进制明文
        """
        # 生成子密钥（解密时子密钥顺序相反）
        k1, k2 = self.generate_subkeys(key)

        # 初始置换
        ip_result = self.permute(ciphertext, self.IP)

        # 分为左右两部分
        left = ip_result[:4]
        right = ip_result[4:]

        # 第一轮Feistel网络（使用k2）
        f_output = self.f_function(right, k2)
        new_left = self.xor_bits(left, f_output)
        new_right = right

        # 交换
        left2 = new_right
        right2 = new_left

        # 第二轮Feistel网络（使用k1）
        f_output2 = self.f_function(right2, k1)
        new_left2 = self.xor_bits(left2, f_output2)
        new_right2 = right2

        # 合并
        pre_output = new_left2 + new_right2

        # 最终置换
        plaintext = self.permute(pre_output, self.IP_INV)

        return plaintext

    def text_to_bits(self, text):
        """
        将ASCII文本转换为二进制字符串
        每个字符转换为8位二进制
        """
        bits = []
        for char in text:
            # 将字符转换为8位二进制，不足8位前面补0
            char_bits = format(ord(char), '08b')
            bits.append(char_bits)
        return ''.join(bits)

    def bits_to_text(self, bits):
        """
        将二进制字符串转换为ASCII文本
        每8位二进制转换为一个字符
        """
        text = []
        # 确保位数是8的倍数
        if len(bits) % 8 != 0:
            raise ValueError("二进制字符串长度必须是8的倍数")

        # 每8位一组进行转换
        for i in range(0, len(bits), 8):
            byte = bits[i:i + 8]
            # 转换为整数，再转换为字符
            text.append(chr(int(byte, 2)))
        return ''.join(text)

    def encrypt_ascii(self, plaintext, key):
        """
        加密ASCII字符串
        plaintext: ASCII字符串
        key: 10位二进制字符串
        返回: 加密后的ASCII字符串
        """
        # 将明文转换为二进制
        plaintext_bits = self.text_to_bits(plaintext)

        # 按8位分组加密
        ciphertext_bits = []
        for i in range(0, len(plaintext_bits), 8):
            block = plaintext_bits[i:i + 8]
            # 加密单个块
            encrypted_block = self.encrypt_bits(block, key)
            ciphertext_bits.append(encrypted_block)

        # 将加密后的二进制转换回文本
        return self.bits_to_text(''.join(ciphertext_bits))

    def decrypt_ascii(self, ciphertext, key):
        """
        解密ASCII字符串
        ciphertext: 加密后的ASCII字符串
        key: 10位二进制字符串
        返回: 解密后的ASCII字符串
        """
        # 将密文转换为二进制
        ciphertext_bits = self.text_to_bits(ciphertext)

        # 按8位分组解密
        plaintext_bits = []
        for i in range(0, len(ciphertext_bits), 8):
            block = ciphertext_bits[i:i + 8]
            # 解密单个块
            decrypted_block = self.decrypt_bits(block, key)
            plaintext_bits.append(decrypted_block)

        # 将解密后的二进制转换回文本
        return self.bits_to_text(''.join(plaintext_bits))

    def brute_force(self, plaintext, ciphertext, progress_callback=None):
        """
        暴力破解密钥
        plaintext: 8位二进制明文
        ciphertext: 8位二进制密文
        progress_callback: 进度回调函数，参数为进度百分比
        返回: 所有可能的密钥列表
        """
        possible_keys = []
        total_keys = 1024  # 2^10 = 1024

        for i in range(total_keys):
            # 生成10位密钥
            key = format(i, '010b')

            # 尝试加密
            encrypted = self.encrypt_bits(plaintext, key)

            # 检查是否匹配
            if encrypted == ciphertext:
                possible_keys.append(key)

            # 更新进度
            if progress_callback and i % 10 == 0:  # 每10个密钥更新一次进度
                progress = (i / total_keys) * 100
                progress_callback(progress)

        # 确保进度达到100%
        if progress_callback:
            progress_callback(100)

        return possible_keys
