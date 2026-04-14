"""
Password Complexity Checker
Prodigy Infotech - Task 03
A comprehensive tool to assess password strength with detailed feedback
"""

import re
import getpass
import sys
from datetime import datetime

class PasswordStrengthChecker:
    def __init__(self):
        self.common_passwords = self.load_common_passwords()
        
    def load_common_passwords(self):
        """Load list of common weak passwords"""
        return {
            'password', '123456', '12345678', 'qwerty', 'abc123', 
            'monkey', 'letmein', 'dragon', 'baseball', 'iloveyou',
            'trustno1', 'sunshine', 'master', 'hello', 'admin',
            'welcome', 'shadow', 'superman', 'football', 'password123'
        }
    
    def assess_password_strength(self, password):
        """
        Assess password strength and provide detailed feedback.
        
        Args:
            password (str): Password to check
            
        Returns:
            tuple: (strength_level, feedback_list, score, details)
        """
        if not password:
            return "Invalid", ["❌ Password cannot be empty"], 0, {}
        
        score = 0
        feedback = []
        details = {}
        
        # Check against common passwords
        if password.lower() in self.common_passwords:
            return "🔴 Very Weak", [
                "❌ This is a commonly used password!",
                "❌ Easily guessable - please choose a unique password"
            ], 0, {"common": True}
        
        # 1. Length Check (Most Important)
        length = len(password)
        details['length'] = length
        if length >= 16:
            score += 3
            feedback.append("✅ EXCELLENT: 16+ characters (Maximum security)")
        elif length >= 12:
            score += 2
            feedback.append("✅ GOOD: 12+ characters (Strong)")
        elif length >= 8:
            score += 1
            feedback.append("✓ OKAY: 8+ characters (Minimum acceptable)")
        else:
            feedback.append("❌ WEAK: Too short (Use at least 8 characters, ideally 12+)")
        
        # 2. Character Variety
        # Uppercase
        has_upper = bool(re.search(r'[A-Z]', password))
        details['has_upper'] = has_upper
        if has_upper:
            score += 1
            feedback.append("✅ Has uppercase letters (A-Z)")
        else:
            feedback.append("❌ Missing uppercase letters - Add A-Z")
        
        # Lowercase
        has_lower = bool(re.search(r'[a-z]', password))
        details['has_lower'] = has_lower
        if has_lower:
            score += 1
            feedback.append("✅ Has lowercase letters (a-z)")
        else:
            feedback.append("❌ Missing lowercase letters - Add a-z")
        
        # Numbers
        has_digit = bool(re.search(r'\d', password))
        details['has_digit'] = has_digit
        if has_digit:
            score += 1
            feedback.append("✅ Has numbers (0-9)")
        else:
            feedback.append("❌ Missing numbers - Add 0-9")
        
        # Special Characters
        special_chars = r'[!@#$%^&*()_+\-=\[\]{};\'":,.<>/?\\|`~]'
        has_special = bool(re.search(special_chars, password))
        details['has_special'] = has_special
        if has_special:
            score += 1
            feedback.append("✅ Has special characters (!@#$% etc.)")
        else:
            feedback.append("❌ Missing special characters - Add !@#$%")
        
        # 3. Advanced Checks
        # Check for sequences (abc, 123, etc.)
        if re.search(r'(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)', password.lower()):
            feedback.append("⚠️  Contains sequential letters (abc) - Avoid patterns")
            score -= 0.5
        
        if re.search(r'(123|234|345|456|567|678|789|890)', password):
            feedback.append("⚠️  Contains sequential numbers (123) - Avoid patterns")
            score -= 0.5
        
        # Check for repeated characters
        if re.search(r'(.)\1{2,}', password):
            feedback.append("⚠️  Contains repeated characters (aaa) - Avoid repetition")
            score -= 0.5
        
        # Check for keyboard patterns
        keyboard_patterns = ['qwerty', 'asdfgh', 'zxcvbn', 'qwertyuiop', 'asdfghjkl']
        for pattern in keyboard_patterns:
            if pattern in password.lower():
                feedback.append("⚠️  Contains keyboard pattern - Avoid easy sequences")
                score -= 1
                break
        
        # 4. Entropy Bonus (Mix of character types)
        unique_chars = len(set(password))
        details['unique_chars'] = unique_chars
        if unique_chars > length * 0.7:  # High uniqueness
            score += 1
            feedback.append("✅ Excellent character variety (High uniqueness)")
        
        # Normalize score (ensure between 0 and 10)
        score = max(0, min(10, score))
        
        # Determine strength level
        if score >= 9:
            strength = "🔒 VERY STRONG"
            color_code = '\033[92m'  # Green
        elif score >= 7:
            strength = "🟢 STRONG"
            color_code = '\033[94m'  # Blue
        elif score >= 5:
            strength = "🟡 MEDIUM"
            color_code = '\033[93m'  # Yellow
        elif score >= 3:
            strength = "🟠 WEAK"
            color_code = '\033[91m'  # Light Red
        else:
            strength = "🔴 VERY WEAK"
            color_code = '\033[91m'  # Red
        
        # Add score-based feedback
        if score >= 7:
            feedback.append("🎉 EXCELLENT! This password is very secure")
        elif score >= 5:
            feedback.append("👍 Good password, but could be stronger")
        else:
            feedback.append("⚠️  This password is too weak - Consider improving it")
        
        return strength, feedback, score, details
    
    def estimate_crack_time(self, password):
        """
        Estimate time to crack the password.
        Based on length and character set size.
        """
        length = len(password)
        
        # Determine character set size
        charset_size = 0
        if re.search(r'[a-z]', password):
            charset_size += 26
        if re.search(r'[A-Z]', password):
            charset_size += 26
        if re.search(r'\d', password):
            charset_size += 10
        if re.search(r'[!@#$%^&*()_+\-=\[\]{};\'":,.<>/?\\|`~]', password):
            charset_size += 32
        
        if charset_size == 0:
            return "Unknown"
        
        # Calculate total combinations
        combinations = charset_size ** length
        
        # Assume 1 billion guesses per second (modern GPU)
        seconds = combinations / 1_000_000_000
        
        if seconds < 60:
            return "Less than a minute"
        elif seconds < 3600:
            return f"About {seconds/60:.0f} minutes"
        elif seconds < 86400:
            return f"About {seconds/3600:.0f} hours"
        elif seconds < 31536000:
            return f"About {seconds/86400:.0f} days"
        elif seconds < 3153600000:
            return f"About {seconds/31536000:.0f} years"
        else:
            return "Centuries (Very Secure)"
    
    def generate_suggestions(self, password, score, details):
        """Generate specific improvement suggestions"""
        suggestions = []
        
        if details.get('length', 0) < 12:
            suggestions.append(f"• Increase length to 12+ characters (currently {details['length']})")
        
        if not details.get('has_upper', False):
            suggestions.append("• Add uppercase letters (A-Z)")
        
        if not details.get('has_lower', False):
            suggestions.append("• Add lowercase letters (a-z)")
        
        if not details.get('has_digit', False):
            suggestions.append("• Add numbers (0-9)")
        
        if not details.get('has_special', False):
            suggestions.append("• Add special characters (!@#$%^&*)")
        
        if score < 5:
            suggestions.append("• Use a passphrase: multiple random words (e.g., 'PurpleMonkeyDinosaur!')")
            suggestions.append("• Avoid personal information (names, birthdays)")
            suggestions.append("• Don't reuse passwords across different sites")
        
        return suggestions


def display_banner():
    """Display cool banner for the tool"""
    banner = """
    ╔══════════════════════════════════════════════════════════╗
    ║     🔐 PASSWORD COMPLEXITY CHECKER - Prodigy Infotech    ║
    ║                   Task 03 - Security Tool                ║
    ╚══════════════════════════════════════════════════════════╝
    """
    print(banner)


def main():
    """Main interactive function"""
    checker = PasswordStrengthChecker()
    
    display_banner()
    
    print("\n📋 Password Requirements:")
    print("   ✓ Minimum 8 characters (12+ recommended)")
    print("   ✓ Uppercase and lowercase letters")
    print("   ✓ At least one number")
    print("   ✓ At least one special character (!@#$%^&*)")
    print("   ✓ Avoid common patterns and personal info")
    print("\n" + "="*60 + "\n")
    
    while True:
        # Get password input (hidden)
        print("Enter your password to check (or 'quit' to exit):")
        password = getpass.getpass("Password: ")
        
        if password.lower() in ['quit', 'exit', 'q']:
            print("\n👋 Stay secure! Goodbye!")
            break
        
        # Check if empty
        if not password:
            print("❌ Password cannot be empty!\n")
            continue
        
        # Assess password
        print("\n" + "="*60)
        print("🔍 ANALYZING PASSWORD...")
        print("="*60)
        
        strength, feedback_list, score, details = checker.assess_password_strength(password)
        
        # Display results
        print(f"\n📊 Password Strength: {strength}")
        print(f"📈 Security Score: {score}/10")
        
        # Estimate crack time
        crack_time = checker.estimate_crack_time(password)
        print(f"⏱️  Estimated crack time: {crack_time}")
        
        # Show details
        print(f"\n📝 Password Details:")
        print(f"   • Length: {details.get('length', 0)} characters")
        print(f"   • Unique characters: {details.get('unique_chars', 0)}")
        print(f"   • Character types: ", end="")
        types = []
        if details.get('has_lower'): types.append("lowercase")
        if details.get('has_upper'): types.append("uppercase")
        if details.get('has_digit'): types.append("numbers")
        if details.get('has_special'): types.append("special")
        print(", ".join(types) if types else "none")
        
        # Show feedback
        print("\n📋 Detailed Feedback:")
        for fb in feedback_list:
            print(f"   {fb}")
        
        # Show suggestions for improvement
        if score < 7:
            print("\n💡 RECOMMENDATIONS TO IMPROVE:")
            suggestions = checker.generate_suggestions(password, score, details)
            for suggestion in suggestions:
                print(f"   {suggestion}")
        
        # Show example strong password
        if score < 5:
            print("\n✨ EXAMPLE STRONG PASSWORD:")
            print("   • Use a passphrase: 'CorrectHorseBatteryStaple!'")
            print("   • Random string: 'xK9#mP2$vL8@nQ5'")
            print("   • Memorable: 'MyDogLoves2Eat$Treats!'")
        
        print("\n" + "="*60)
        
        # Ask to continue
        again = input("\nCheck another password? (y/n): ").strip().lower()
        if again != 'y':
            print("\n👋 Stay secure! Use strong passwords!")
            break
        print()


def batch_check():
    """Optional: Check multiple passwords from a file"""
    print("\n📁 Batch Password Check Mode")
    file_path = input("Enter file path with passwords (one per line): ").strip()
    
    try:
        with open(file_path, 'r') as f:
            passwords = [line.strip() for line in f if line.strip()]
        
        checker = PasswordStrengthChecker()
        results = []
        
        print(f"\nChecking {len(passwords)} passwords...\n")
        
        for pwd in passwords:
            strength, _, score, _ = checker.assess_password_strength(pwd)
            results.append((pwd[:10] + "..." if len(pwd) > 10 else pwd, strength, score))
        
        # Display summary
        print("\n📊 BATCH RESULTS SUMMARY:")
        print("-" * 50)
        for pwd, strength, score in results:
            print(f"  {pwd:15} → {strength:15} (Score: {score}/10)")
        
        # Statistics
        strong = sum(1 for _, s, _ in results if "VERY STRONG" in s or "STRONG" in s)
        medium = sum(1 for _, s, _ in results if "MEDIUM" in s)
        weak = sum(1 for _, s, _ in results if "WEAK" in s)
        
        print("\n📈 STATISTICS:")
        print(f"  Strong passwords: {strong}")
        print(f"  Medium passwords: {medium}")
        print(f"  Weak passwords: {weak}")
        
    except FileNotFoundError:
        print(f"❌ File not found: {file_path}")
    except Exception as e:
        print(f"❌ Error: {e}")


if __name__ == "__main__":
    # Run main interactive mode
    main()
    
    # Uncomment for batch mode
    # batch_check()
