
package com.sp.secureauth.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class EmailSendingService {

    private final JavaMailSender mailSender;

    @Value("${spring.mail.username}")
    private String fromEmail;

    public EmailSendingService(JavaMailSender mailSender) {
        this.mailSender = mailSender;
    }

    public void sendVerificationEmail(String toEmail, String verificationLink) {

        SimpleMailMessage message = new SimpleMailMessage();

        message.setTo(toEmail);
        message.setSubject("Email Verification");
        message.setText(
                "Please click the link below to verify your email:\n"
                        + verificationLink
        );
        message.setFrom(fromEmail);

        mailSender.send(message);
    }

    public void sendPasswordResetEmail(String toEmail, String resetLink) {

        SimpleMailMessage message = new SimpleMailMessage();

        message.setTo(toEmail);
        message.setSubject("Password Reset Request");
        message.setText(
                "We received a request to reset your password.\n\n"
                        + "Click the link below to reset your password:\n"
                        + resetLink
                        + "\n\n"
                        + "This link will expire in 15 minutes.\n"
                        + "If you did not request a password reset, please ignore this email."
        );
        message.setFrom(fromEmail);

        mailSender.send(message);
    }
}
