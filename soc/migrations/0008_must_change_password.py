from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('soc', '0007_fix_block_event_flag'),
    ]

    operations = [
        migrations.AddField(
            model_name='profile',
            name='must_change_password',
            field=models.BooleanField(default=False, help_text='Set for admin-issued temporary passwords; cleared when the user picks their own'),
        ),
    ]
