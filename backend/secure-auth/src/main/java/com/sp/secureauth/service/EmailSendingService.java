package com.sp.secureauth.service;

import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class EmailSendingService {

    private final JavaMailSender mailSender;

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
        message.setFrom("sanketpatil11370@gmail.com");

        mailSender.send(message);
    }
}

