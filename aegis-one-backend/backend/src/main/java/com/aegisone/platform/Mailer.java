package com.aegisone.platform;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/** Sends mail in the background after the current transaction, so timing does not reveal whether an account exists. */
@Component
public class Mailer {
    private static final Logger log = LoggerFactory.getLogger(Mailer.class);
    private final Settings settings;
    private final JavaMailSenderImpl sender = new JavaMailSenderImpl();

    Mailer(Settings settings) {
        this.settings = settings;
        var m = settings.mail();
        sender.setHost(m.host());
        sender.setPort(m.port());
        if (!m.username().isEmpty()) { sender.setUsername(m.username()); sender.setPassword(m.password()); }
        var p = sender.getJavaMailProperties();
        p.put("mail.smtp.auth", String.valueOf(!m.username().isEmpty()));
        p.put("mail.smtp.starttls.enable", String.valueOf(m.tls()));
        p.put("mail.smtp.starttls.required", String.valueOf(m.tls()));
        p.put("mail.smtp.connectiontimeout", "5000");
        p.put("mail.smtp.timeout", "10000");
    }

    /** Ordinary threads: the mail library blocks inside synchronized code, which would hold up every virtual thread of the server. */
    private final java.util.concurrent.ExecutorService threads = java.util.concurrent.Executors.newFixedThreadPool(2, Thread.ofPlatform().daemon().name("mail-", 0).factory());

    public boolean configured() { return !settings.mail().host().isEmpty(); }

    public void send(String to, String subject, String text) {
        Runnable deliver = () -> threads.execute(() -> deliver(to, subject, text));
        if (TransactionSynchronizationManager.isSynchronizationActive())
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() { @Override public void afterCommit() { deliver.run(); } });
        else deliver.run();
    }

    public void link(String to, String subject, String intro, String path, String token) {
        send(to, subject, intro + "\n\n" + settings.publicUrl() + path + "?token=" + token + "\n\nIf you did not ask for this, ignore this mail.\n\nAEGIS ONE");
    }

    private void deliver(String to, String subject, String text) {
        if (!configured()) { log.error("MAIL_HOST is not set, so \"{}\" was not sent", subject); return; }
        try {
            var mail = new SimpleMailMessage();
            mail.setFrom(settings.mail().from());
            mail.setTo(to);
            mail.setSubject(subject);
            mail.setText(text);
            sender.send(mail);
        } catch (RuntimeException e) {
            log.error("a mail could not be sent: {}", e.getMessage());
        }
    }
}
