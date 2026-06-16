mail_password='silc xsxq fcvj ekxx'
import smtplib
from email.message import EmailMessage
mail_password='silc xsxq fcvj ekxx'
def send_mail(to,subject,body):
    server=smtplib.SMTP_SSL('smtp.gmail.com',465)
    server.login('21it1030@gmail.com',mail_password)
    msg=EmailMessage()
    msg['FROM']='21it1030@gmail.com'
    msg['TO']=to
    msg['SUBJECT']=subject
    msg.set_content(body)
    server.send_message(msg)
    print('msg send')
    server.close()
